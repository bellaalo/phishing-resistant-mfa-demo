import { randomBytes, randomUUID } from "node:crypto";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type { AppConfig } from "./config.js";
import { HttpError } from "./errors.js";
import {
  burnRecoveryComparison,
  generateRecoveryCodeSet,
  replaceOneRecoveryCode,
  verifyRecoveryCode,
} from "./recovery-codes.js";
import type { RateLimiter, Clock } from "./rate-limit.js";
import type { Store } from "./store.js";
import type { Challenge, Credential, DeviceType, RecoveryGrant, Session, User } from "./types.js";

export interface Deps {
  config: AppConfig;
  store: Store;
  clock: Clock;
  limiter: RateLimiter;
}

const USERNAME = /^[a-z0-9](?:[a-z0-9._-]{1,30}[a-z0-9])?$/;

export async function beginRegistration(
  deps: Deps,
  input: { username: string; displayName: string },
): Promise<{ options: Awaited<ReturnType<typeof generateRegistrationOptions>> }> {
  const username = normalizeUsername(input.username);
  const displayName = normalizeDisplayName(input.displayName);
  if (deps.store.getUserByUsername(username)) {
    throw new HttpError(409, "username_taken", "That username is already registered on this instance.");
  }
  const userHandle = Uint8Array.from(randomBytes(32));
  const options = await generateRegistrationOptions({
    rpName: deps.config.rpName,
    rpID: deps.config.rpId,
    userName: username,
    userDisplayName: displayName,
    userID: userHandle,
    attestationType: "none",
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
    timeout: 120_000,
  });
  deps.store.saveChallenge({
    challenge: options.challenge,
    purpose: "register",
    pinned: false,
    userId: null,
    username,
    displayName,
    userHandle: options.user.id,
    expiresAt: deps.clock() + deps.config.challengeTtlMs,
  });
  return { options };
}

export async function finishRegistration(
  deps: Deps,
  response: RegistrationResponseJSON,
  nickname: string | undefined,
): Promise<{ user: User; session: Session; recoveryCodes: string[] }> {
  const pending = consume(deps, response.response.clientDataJSON, "register");
  if (!pending.username || !pending.displayName || !pending.userHandle) {
    throw new HttpError(400, "challenge", "This registration challenge is incomplete. Start again.");
  }
  if (deps.store.getUserByUsername(pending.username)) {
    throw new HttpError(409, "username_taken", "That username is already registered on this instance.");
  }
  const credential = await verifiedCredential(deps, response, pending.challenge);
  const named = { ...credential, nickname: nicknameOrDefault(nickname, credential.deviceType, deps.clock()) };
  const { plaintext, records } = generateRecoveryCodeSet(
    deps.config.recoveryCodeCount,
    deps.config.pbkdf2Iterations,
    deps.store.pepper,
  );
  const now = new Date(deps.clock()).toISOString();
  const user: User = {
    id: randomUUID(),
    username: pending.username,
    displayName: pending.displayName,
    userHandle: pending.userHandle,
    createdAt: now,
    credentials: [named],
    recoveryCodes: records,
    notifications: [
      {
        id: randomUUID(),
        createdAt: now,
        read: false,
        message:
          "Account created and a passkey was bound. In a production system this event would also be sent on a channel that does not depend on this session (SP 800-63B-4 §4.6).",
      },
    ],
    failedAttempts: 0,
    lockedUntil: null,
  };
  deps.store.insertUser(user);
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "account_created",
    detail: `Passkey ${named.aaguid} bound at enrollment (${named.deviceType}).`,
  });
  const session = openSession(deps, user, named);
  return { user, session, recoveryCodes: plaintext };
}

export async function beginAuthentication(
  deps: Deps,
  username: string | undefined,
): Promise<{ options: Awaited<ReturnType<typeof generateAuthenticationOptions>> }> {
  const normalized = username ? normalizeUsername(username) : undefined;
  const user = normalized ? deps.store.getUserByUsername(normalized) : undefined;
  if (user) releaseLockIfExpired(deps, user);
  if (user?.lockedUntil && user.lockedUntil > deps.clock()) {
    throw new HttpError(
      423,
      "locked",
      "This account is temporarily locked after repeated failures. Try again later.",
    );
  }

  // Unknown usernames still receive a ceremony-shaped response so the client cannot tell
  // "no such account" from "no credential on this authenticator" by the options alone.
  // A lockout message does reveal that the account exists; that tradeoff is noted in the docs.
  const allowCredentials = user
    ? user.credentials.filter((credential) => !credential.cloneSuspected).map(descriptor)
    : [{ id: isoBase64URL.fromBuffer(randomBytes(16)), transports: ["internal"] }];

  const options = await generateAuthenticationOptions({
    rpID: deps.config.rpId,
    userVerification: "required",
    allowCredentials: normalized ? allowCredentials : undefined,
    timeout: 60_000,
  });
  deps.store.saveChallenge({
    challenge: options.challenge,
    purpose: "authenticate",
    pinned: Boolean(normalized),
    userId: user?.id ?? null,
    username: user?.username ?? null,
    displayName: null,
    userHandle: user?.userHandle ?? null,
    expiresAt: deps.clock() + deps.config.challengeTtlMs,
  });
  return { options };
}

export async function finishAuthentication(
  deps: Deps,
  response: AuthenticationResponseJSON,
): Promise<{ user: User; session: Session }> {
  const pending = consume(deps, response.response.clientDataJSON, "authenticate");
  const located = deps.store.findCredential(response.id);
  if (!located) {
    deps.store.addEvent({
      userId: null,
      username: pending.username,
      kind: "authentication_failed",
      detail: "No stored credential matched the assertion.",
    });
    throw new HttpError(401, "auth_failed", "Sign-in could not be verified.");
  }
  if (pending.pinned && pending.userId !== located.user.id) {
    deps.store.addEvent({
      userId: located.user.id,
      username: located.user.username,
      kind: "authentication_failed",
      detail: "The passkey does not belong to the username entered for this ceremony.",
    });
    throw new HttpError(401, "auth_failed", "Sign-in could not be verified.");
  }
  const user = deps.store.getUserById(located.user.id);
  if (!user) throw new HttpError(401, "auth_failed", "Sign-in could not be verified.");
  releaseLockIfExpired(deps, user);
  if (user.lockedUntil && user.lockedUntil > deps.clock()) {
    throw new HttpError(423, "locked", "This account is temporarily locked after repeated failures. Try again later.");
  }
  const credential = user.credentials.find((item) => item.id === response.id);
  if (!credential || credential.cloneSuspected) {
    throw new HttpError(401, "auth_failed", "Sign-in could not be verified.");
  }
  if (response.response.userHandle && response.response.userHandle !== user.userHandle) {
    recordFailure(deps, user.id, "authentication_failed", "User handle did not match the account.");
    throw new HttpError(401, "auth_failed", "Sign-in could not be verified.");
  }
  const checked = await checkAssertion(deps, user, credential, response, pending.challenge);
  const session = openSession(deps, user, checked);
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "authentication_succeeded",
    detail: `Passkey ${credential.nickname} verified (UV required, ${checked.deviceType}).`,
  });
  return { user: deps.store.getUserById(user.id) ?? user, session };
}

export async function beginStepUp(deps: Deps, user: User): Promise<{ options: Awaited<ReturnType<typeof generateAuthenticationOptions>> }> {
  const options = await authenticationOptionsFor(deps, user);
  deps.store.saveChallenge({
    challenge: options.challenge,
    purpose: "step-up",
    pinned: true,
    userId: user.id,
    username: user.username,
    displayName: null,
    userHandle: user.userHandle,
    expiresAt: deps.clock() + deps.config.challengeTtlMs,
  });
  return { options };
}

export async function finishStepUp(
  deps: Deps,
  session: Session,
  response: AuthenticationResponseJSON,
): Promise<Session> {
  const pending = consume(deps, response.response.clientDataJSON, "step-up");
  if (pending.userId !== session.userId) {
    throw new HttpError(401, "auth_failed", "Confirmation could not be verified.");
  }
  const user = requireUser(deps, session.userId);
  const credential = user.credentials.find((item) => item.id === response.id && !item.cloneSuspected);
  if (!credential) throw new HttpError(401, "auth_failed", "Confirmation could not be verified.");
  await checkAssertion(deps, user, credential, response, pending.challenge);
  const until = deps.clock() + deps.config.stepUpTtlMs;
  const updated = deps.store.updateSession(session.id, (current) => {
    current.stepUpUntil = until;
    current.lastSeen = deps.clock();
  });
  if (!updated) throw new HttpError(401, "unauthorized", "Sign in again.");
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "step_up_succeeded",
    detail: "Fresh passkey assertion recorded for an account change.",
  });
  return updated;
}

export async function beginAddAuthenticator(
  deps: Deps,
  user: User,
): Promise<{ options: Awaited<ReturnType<typeof generateRegistrationOptions>> }> {
  if (user.credentials.length >= deps.config.maxCredentials) {
    throw new HttpError(409, "limit", `This account already has ${deps.config.maxCredentials} passkeys.`);
  }
  const options = await generateRegistrationOptions({
    rpName: deps.config.rpName,
    rpID: deps.config.rpId,
    userName: user.username,
    userDisplayName: user.displayName,
    userID: isoBase64URL.toBuffer(user.userHandle),
    attestationType: "none",
    excludeCredentials: user.credentials.map(descriptor),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
    timeout: 120_000,
  });
  deps.store.saveChallenge({
    challenge: options.challenge,
    purpose: "add",
    pinned: true,
    userId: user.id,
    username: user.username,
    displayName: user.displayName,
    userHandle: user.userHandle,
    expiresAt: deps.clock() + deps.config.challengeTtlMs,
  });
  return { options };
}

export async function finishAddAuthenticator(
  deps: Deps,
  session: Session,
  response: RegistrationResponseJSON,
  nickname: string | undefined,
): Promise<User> {
  const pending = consume(deps, response.response.clientDataJSON, "add");
  if (pending.userId !== session.userId) {
    throw new HttpError(400, "challenge", "This enrollment challenge does not belong to the signed-in account.");
  }
  const user = requireUser(deps, session.userId);
  if (user.credentials.length >= deps.config.maxCredentials) {
    throw new HttpError(409, "limit", `This account already has ${deps.config.maxCredentials} passkeys.`);
  }
  const credential = await verifiedCredential(deps, response, pending.challenge);
  if (deps.store.findCredential(credential.id)) {
    throw new HttpError(409, "duplicate", "That passkey is already registered.");
  }
  credential.nickname = nicknameOrDefault(nickname, credential.deviceType, deps.clock());
  const now = new Date(deps.clock()).toISOString();
  deps.store.updateUser(user.id, (current) => {
    current.credentials.push(credential);
    current.notifications.unshift({
      id: randomUUID(),
      createdAt: now,
      read: false,
      message: `A passkey named “${credential.nickname}” was added. If this was not you, remove it and replace your recovery codes.`,
    });
  });
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "passkey_added",
    detail: `${credential.nickname} bound during an authenticated session (${credential.deviceType}).`,
  });
  return requireUser(deps, user.id);
}

export function removeAuthenticator(deps: Deps, user: User, credentialId: string): User {
  if (user.credentials.length <= 1) {
    throw new HttpError(
      409,
      "last_authenticator",
      "Register another passkey before removing this one. An account with no passkey can only be recovered with a recovery code.",
    );
  }
  const target = user.credentials.find((credential) => credential.id === credentialId);
  if (!target) throw new HttpError(404, "not_found", "That passkey is not on this account.");
  const now = new Date(deps.clock()).toISOString();
  deps.store.updateUser(user.id, (current) => {
    current.credentials = current.credentials.filter((credential) => credential.id !== credentialId);
    current.notifications.unshift({
      id: randomUUID(),
      createdAt: now,
      read: false,
      message: `Passkey “${target.nickname}” was removed.`,
    });
  });
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "passkey_removed",
    detail: `${target.nickname} (${target.id.slice(0, 8)}…) was unbound.`,
  });
  return requireUser(deps, user.id);
}

export function renameAuthenticator(deps: Deps, user: User, credentialId: string, nickname: string): User {
  const clean = nicknameOrDefault(nickname, "singleDevice", deps.clock());
  if (!nickname.trim()) throw new HttpError(400, "validation", "Give the passkey a name.");
  const target = user.credentials.find((credential) => credential.id === credentialId);
  if (!target) throw new HttpError(404, "not_found", "That passkey is not on this account.");
  deps.store.updateUser(user.id, (current) => {
    const credential = current.credentials.find((item) => item.id === credentialId);
    if (credential) credential.nickname = clean;
  });
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "passkey_renamed",
    detail: `Passkey renamed to ${clean}.`,
  });
  return requireUser(deps, user.id);
}

export function replaceRecoveryCodes(deps: Deps, user: User): { user: User; recoveryCodes: string[] } {
  const { plaintext, records } = generateRecoveryCodeSet(
    deps.config.recoveryCodeCount,
    deps.config.pbkdf2Iterations,
    deps.store.pepper,
  );
  const now = new Date(deps.clock()).toISOString();
  deps.store.updateUser(user.id, (current) => {
    current.recoveryCodes = records;
    current.notifications.unshift({
      id: randomUUID(),
      createdAt: now,
      read: false,
      message: "Recovery codes were replaced. Codes printed earlier no longer work.",
    });
  });
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "recovery_codes_replaced",
    detail: "A new saved recovery-code set was issued after a fresh passkey assertion.",
  });
  return { user: requireUser(deps, user.id), recoveryCodes: plaintext };
}

export function beginRecovery(
  deps: Deps,
  username: string,
  code: string,
): { grant: RecoveryGrant; replacementCode: string } {
  const normalized = normalizeUsername(username);
  const user = deps.store.getUserByUsername(normalized);
  if (!user) {
    burnRecoveryComparison(deps.store.pepper, deps.config.pbkdf2Iterations, deps.config.recoveryCodeCount);
    deps.store.addEvent({
      userId: null,
      username: normalized,
      kind: "recovery_failed",
      detail: "Recovery attempt for an unknown username.",
    });
    throw new HttpError(401, "recovery_failed", "Recovery could not be completed.");
  }
  releaseLockIfExpired(deps, user);
  if (user.lockedUntil && user.lockedUntil > deps.clock()) {
    throw new HttpError(423, "locked", "This account is temporarily locked after repeated failures. Try again later.");
  }
  const match = verifyRecoveryCode(user.recoveryCodes, code, deps.store.pepper);
  if (!match) {
    recordFailure(deps, user.id, "recovery_failed", "Recovery code did not match an unused code.");
    throw new HttpError(401, "recovery_failed", "Recovery could not be completed.");
  }
  const now = deps.clock();
  const nowIso = new Date(now).toISOString();
  const replaced = replaceOneRecoveryCode(
    user.recoveryCodes,
    match.id,
    deps.config.pbkdf2Iterations,
    deps.store.pepper,
    nowIso,
  );
  // The replacement code stays hashed until enrollment finishes, then its plaintext is shown once.
  // The presented code is already spent, so it cannot be replayed if enrollment is abandoned.
  deps.store.updateUser(user.id, (current) => {
    current.recoveryCodes = replaced.records;
    current.failedAttempts = 0;
    current.lockedUntil = null;
    current.notifications.unshift({
      id: randomUUID(),
      createdAt: nowIso,
      read: false,
      message:
        "A recovery code was accepted. It does not sign you in. It only allows a replacement passkey to be registered for a few minutes.",
    });
  });
  const grant: RecoveryGrant = {
    id: randomBytes(32).toString("base64url"),
    userId: user.id,
    createdAt: now,
    expiresAt: now + deps.config.recoveryGrantTtlMs,
    codeId: match.id,
  };
  deps.store.saveGrant(grant);
  // Hold the replacement plaintext on the grant by stashing it in an event? No — don't put secrets in the audit log.
  // The replacement record is the last recovery code. We cannot recover its plaintext later.
  // Show the plaintext only after the new passkey is registered, by generating it then... 
  // replaceOneRecoveryCode already stored the hash. I need to return the plaintext to the caller
  // without logging it. Attach it out of band.
  grantPlaintext.set(grant.id, replaced.plaintext);
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "recovery_code_accepted",
    detail: "Saved recovery code accepted. Re-enrollment grant opened. This is not an AAL2 sign-in.",
  });
  return { grant, replacementCode: replaced.plaintext };
}

/**
 * Plaintext of the replacement code, kept in process memory until enrollment completes.
 * It is never written to the store or the audit log. A process restart drops it; the user
 * still has their other unused codes, and the spent code stays spent.
 */
const grantPlaintext = new Map<string, string>();

export function peekReplacementCode(grantId: string): string | undefined {
  return grantPlaintext.get(grantId);
}

export async function beginRecoveryEnrollment(
  deps: Deps,
  grant: RecoveryGrant,
): Promise<{ options: Awaited<ReturnType<typeof generateRegistrationOptions>> }> {
  const user = requireUser(deps, grant.userId);
  const options = await generateRegistrationOptions({
    rpName: deps.config.rpName,
    rpID: deps.config.rpId,
    userName: user.username,
    userDisplayName: user.displayName,
    userID: isoBase64URL.toBuffer(user.userHandle),
    attestationType: "none",
    excludeCredentials: user.credentials.map(descriptor),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
    timeout: 120_000,
  });
  deps.store.saveChallenge({
    challenge: options.challenge,
    purpose: "recover",
    pinned: true,
    userId: user.id,
    username: user.username,
    displayName: user.displayName,
    userHandle: user.userHandle,
    expiresAt: deps.clock() + deps.config.challengeTtlMs,
  });
  return { options };
}

export async function finishRecoveryEnrollment(
  deps: Deps,
  grant: RecoveryGrant,
  response: RegistrationResponseJSON,
  nickname: string | undefined,
): Promise<{ user: User; session: Session; replacementCode: string | null }> {
  const pending = consume(deps, response.response.clientDataJSON, "recover");
  if (pending.userId !== grant.userId) {
    throw new HttpError(400, "challenge", "This recovery challenge does not match the recovery grant.");
  }
  const user = requireUser(deps, grant.userId);
  const credential = await verifiedCredential(deps, response, pending.challenge);
  credential.nickname = nicknameOrDefault(nickname, credential.deviceType, deps.clock());
  const now = new Date(deps.clock()).toISOString();
  deps.store.updateUser(user.id, (current) => {
    current.credentials.push(credential);
    current.failedAttempts = 0;
    current.lockedUntil = null;
    current.notifications.unshift({
      id: randomUUID(),
      createdAt: now,
      read: false,
      message: `Recovery finished. Passkey “${credential.nickname}” was registered. Write down the replacement recovery code if it is shown. This in-app note is not the independent notification SP 800-63B-4 §4.6 requires.`,
    });
  });
  deps.store.deleteGrant(grant.id);
  const replacementCode = grantPlaintext.get(grant.id) ?? null;
  grantPlaintext.delete(grant.id);
  deps.store.addEvent({
    userId: user.id,
    username: user.username,
    kind: "recovery_completed",
    detail: `Replacement passkey ${credential.nickname} bound after a recovery code. Session assurance is a normal passkey sign-in from this point.`,
  });
  const refreshed = requireUser(deps, user.id);
  const session = openSession(deps, refreshed, credential);
  return { user: refreshed, session, replacementCode };
}

export function readSession(deps: Deps, sessionId: string | undefined): Session | undefined {
  if (!sessionId) return undefined;
  const session = deps.store.getSession(sessionId);
  if (!session) return undefined;
  const now = deps.clock();
  if (now > session.absoluteExpiresAt || now - session.lastSeen > deps.config.sessionIdleMs) {
    deps.store.deleteSession(session.id);
    return undefined;
  }
  return deps.store.updateSession(session.id, (current) => {
    current.lastSeen = now;
  });
}

export function readGrant(deps: Deps, grantId: string | undefined): RecoveryGrant | undefined {
  if (!grantId) return undefined;
  const grant = deps.store.getGrant(grantId);
  if (!grant) return undefined;
  if (deps.clock() > grant.expiresAt) {
    deps.store.deleteGrant(grant.id);
    grantPlaintext.delete(grant.id);
    return undefined;
  }
  return grant;
}

function consume(deps: Deps, clientDataJSON: string, purpose: Challenge["purpose"]) {
  const challenge = readClientChallenge(clientDataJSON);
  const pending = deps.store.takeChallenge(challenge);
  if (!pending || pending.expiresAt <= deps.clock() || pending.purpose !== purpose) {
    throw new HttpError(400, "challenge", "This ceremony expired or was already used. Start again.");
  }
  return pending;
}

async function verifiedCredential(
  deps: Deps,
  response: RegistrationResponseJSON,
  expectedChallenge: string,
): Promise<Credential> {
  let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
  try {
    verification = await verifyRegistrationResponse({
      response,
      expectedChallenge,
      expectedOrigin: deps.config.origin,
      expectedRPID: deps.config.rpId,
      requireUserPresence: true,
      requireUserVerification: true,
    });
  } catch (error) {
    throw mapWebAuthnError(error, "The passkey could not be registered.");
  }
  if (!verification.verified) {
    throw new HttpError(400, "auth_failed", "The passkey could not be registered.");
  }
  const info = verification.registrationInfo;
  if (!info.userVerified) {
    throw new HttpError(400, "user_verification", "User verification is required. Use a passkey that checks a PIN or biometric.");
  }
  assertBackupPolicy(deps, info.credentialDeviceType);
  if (deps.store.findCredential(info.credential.id)) {
    throw new HttpError(409, "duplicate", "That passkey is already registered.");
  }
  return {
    id: info.credential.id,
    publicKey: isoBase64URL.fromBuffer(info.credential.publicKey),
    counter: info.credential.counter,
    transports: info.credential.transports ?? response.response.transports ?? [],
    deviceType: info.credentialDeviceType,
    backedUp: info.credentialBackedUp,
    aaguid: info.aaguid,
    nickname: "",
    createdAt: new Date(deps.clock()).toISOString(),
    lastUsedAt: null,
    cloneSuspected: false,
  };
}

async function checkAssertion(
  deps: Deps,
  user: User,
  credential: Credential,
  response: AuthenticationResponseJSON,
  expectedChallenge: string,
): Promise<Credential> {
  if (credential.cloneSuspected) {
    throw new HttpError(401, "counter_regressed", "This passkey was blocked because its signature counter moved backwards.");
  }
  let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge,
      expectedOrigin: deps.config.origin,
      expectedRPID: deps.config.rpId,
      requireUserVerification: true,
      credential: {
        id: credential.id,
        publicKey: isoBase64URL.toBuffer(credential.publicKey),
        counter: credential.counter,
        transports: credential.transports,
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (message.includes("counter value")) {
      deps.store.updateUser(user.id, (current) => {
        const found = current.credentials.find((item) => item.id === credential.id);
        if (found) found.cloneSuspected = true;
      });
      deps.store.addEvent({
        userId: user.id,
        username: user.username,
        kind: "counter_regressed",
        detail: `Signature counter for ${credential.nickname} moved backwards. The credential is blocked.`,
      });
      throw new HttpError(
        401,
        "counter_regressed",
        "This passkey reported a signature counter that went backwards, which can mean the key was cloned. It has been blocked. Sign in with another passkey and remove it.",
      );
    }
    recordFailure(deps, user.id, "authentication_failed", message || "Assertion rejected.");
    throw mapWebAuthnError(error, "Sign-in could not be verified.");
  }
  if (!verification.verified || !verification.authenticationInfo.userVerified) {
    recordFailure(deps, user.id, "authentication_failed", "Assertion failed user verification.");
    throw new HttpError(401, "auth_failed", "Sign-in could not be verified.");
  }
  assertBackupPolicy(deps, verification.authenticationInfo.credentialDeviceType);
  const nowIso = new Date(deps.clock()).toISOString();
  deps.store.updateUser(user.id, (current) => {
    current.failedAttempts = 0;
    current.lockedUntil = null;
    const found = current.credentials.find((item) => item.id === credential.id);
    if (!found) return;
    found.counter = verification.authenticationInfo.newCounter;
    found.deviceType = verification.authenticationInfo.credentialDeviceType;
    found.backedUp = verification.authenticationInfo.credentialBackedUp;
    found.lastUsedAt = nowIso;
  });
  const refreshed = requireUser(deps, user.id).credentials.find((item) => item.id === credential.id);
  if (!refreshed) throw new HttpError(401, "auth_failed", "Sign-in could not be verified.");
  return refreshed;
}

function assertBackupPolicy(deps: Deps, deviceType: DeviceType): void {
  if (deps.config.rejectBackupEligible && deviceType === "multiDevice") {
    throw new HttpError(
      400,
      "backup_eligible",
      "This passkey reports that its private key can be copied (Backup Eligibility). This instance is set to accept device-bound passkeys only. That flag is a signal from the authenticator, not a FIPS 140 or AAL3 certification.",
    );
  }
}

async function authenticationOptionsFor(deps: Deps, user: User) {
  return generateAuthenticationOptions({
    rpID: deps.config.rpId,
    userVerification: "required",
    allowCredentials: user.credentials.filter((credential) => !credential.cloneSuspected).map(descriptor),
    timeout: 60_000,
  });
}

function openSession(deps: Deps, user: User, credential: Credential): Session {
  const now = deps.clock();
  const session: Session = {
    id: randomBytes(32).toString("base64url"),
    userId: user.id,
    createdAt: now,
    lastSeen: now,
    absoluteExpiresAt: now + deps.config.sessionAbsoluteMs,
    stepUpUntil: null,
    credentialId: credential.id,
    deviceType: credential.deviceType,
    backedUp: credential.backedUp,
    userVerified: true,
  };
  deps.store.saveSession(session);
  return session;
}

function recordFailure(deps: Deps, userId: string, kind: string, detail: string): void {
  const user = deps.store.getUserById(userId);
  if (!user) return;
  const attempts = user.failedAttempts + 1;
  const lock = attempts >= deps.config.maxFailedAttempts;
  deps.store.updateUser(userId, (current) => {
    current.failedAttempts = attempts;
    if (lock) current.lockedUntil = deps.clock() + deps.config.lockoutMs;
  });
  deps.store.addEvent({
    userId,
    username: user.username,
    kind,
    detail,
  });
  if (lock) {
    deps.store.addEvent({
      userId,
      username: user.username,
      kind: "account_locked",
      detail: `Locked for ${Math.round(deps.config.lockoutMs / 60000)} minutes after ${attempts} failed attempts.`,
    });
  }
}

function releaseLockIfExpired(deps: Deps, user: User): void {
  if (user.lockedUntil && user.lockedUntil <= deps.clock()) {
    deps.store.updateUser(user.id, (current) => {
      current.lockedUntil = null;
      current.failedAttempts = 0;
    });
    user.lockedUntil = null;
    user.failedAttempts = 0;
  }
}

function requireUser(deps: Deps, userId: string): User {
  const user = deps.store.getUserById(userId);
  if (!user) throw new HttpError(404, "not_found", "Account not found.");
  return user;
}

function descriptor(credential: { id: string; transports: string[] }) {
  return { id: credential.id, transports: credential.transports };
}

function readClientChallenge(clientDataJSON: string): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(clientDataJSON, "base64url").toString("utf8"));
  } catch {
    throw new HttpError(400, "challenge", "The authenticator response could not be read.");
  }
  if (!parsed || typeof parsed !== "object" || !("challenge" in parsed)) {
    throw new HttpError(400, "challenge", "The authenticator response did not include a challenge.");
  }
  const challenge = (parsed as { challenge?: unknown }).challenge;
  if (typeof challenge !== "string" || challenge.length < 16) {
    throw new HttpError(400, "challenge", "The authenticator response did not include a challenge.");
  }
  return challenge;
}

function mapWebAuthnError(error: unknown, fallback: string): HttpError {
  if (error instanceof HttpError) return error;
  return new HttpError(401, "auth_failed", fallback);
}

function normalizeUsername(input: string): string {
  const username = input.trim().toLowerCase();
  if (!USERNAME.test(username) || username.length < 3) {
    throw new HttpError(
      400,
      "validation",
      "Usernames are 3–32 characters: letters, numbers, dots, underscores, and hyphens.",
    );
  }
  return username;
}

function normalizeDisplayName(input: string): string {
  const displayName = input.trim().replace(/[\u0000-\u001f]/g, "");
  if (displayName.length < 1 || displayName.length > 64) {
    throw new HttpError(400, "validation", "Display name must be 1–64 characters.");
  }
  return displayName;
}

function nicknameOrDefault(input: string | undefined, deviceType: DeviceType, now: number): string {
  const cleaned = (input ?? "").trim().replace(/[\u0000-\u001f]/g, "");
  if (cleaned.length > 40) {
    throw new HttpError(400, "validation", "Passkey name must be 40 characters or fewer.");
  }
  if (cleaned.length > 0) return cleaned;
  const kind = deviceType === "multiDevice" ? "Synced passkey" : "Device passkey";
  return `${kind} · ${new Date(now).toISOString().slice(0, 10)}`;
}
