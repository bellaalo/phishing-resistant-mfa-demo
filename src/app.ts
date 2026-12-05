import express, { type NextFunction, type Request, type Response } from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import {
  beginAddAuthenticator,
  beginAuthentication,
  beginRecovery,
  beginRecoveryEnrollment,
  beginRegistration,
  beginStepUp,
  finishAddAuthenticator,
  finishAuthentication,
  finishRecoveryEnrollment,
  finishRegistration,
  finishStepUp,
  readGrant,
  readSession,
  removeAuthenticator,
  renameAuthenticator,
  replaceRecoveryCodes,
  type Deps,
} from "./ceremonies.js";
import type { AppConfig } from "./config.js";
import { HttpError } from "./errors.js";
import { createRateLimiter, type Clock } from "./rate-limit.js";
import { createStore, type Store } from "./store.js";
import type { Session, User } from "./types.js";

const SESSION_COOKIE = "pr_session";
const GRANT_COOKIE = "pr_recovery";

export interface AppOptions {
  config: AppConfig;
  store?: Store;
  clock?: Clock;
}

export function createApp(options: AppOptions): express.Express {
  const deps: Deps = {
    config: options.config,
    store: options.store ?? createStore(),
    clock: options.clock ?? (() => Date.now()),
    limiter: createRateLimiter(options.clock ?? (() => Date.now())),
  };
  const app = express();
  app.disable("x-powered-by");
  app.use(express.json({ limit: "64kb" }));
  app.use((_req, res, next) => {
    res.setHeader("X-Reference-Demo", "passkey-mfa-reference");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    );
    next();
  });

  app.get("/healthz", (_req, res) => {
    res.json({ ok: true, demo: true });
  });

  app.get("/api/config", (_req, res) => {
    res.json(publicConfig(deps.config));
  });

  app.get("/api/metrics", (_req, res) => {
    res.json({ demo: true, ...deps.store.counts() });
  });

  app.post("/api/register/options", route(async (req, res) => {
    assertWrite(req, deps);
    limit(deps, req, "register", 15);
    const body = objectBody(req);
    const result = await beginRegistration(deps, {
      username: stringField(body, "username"),
      displayName: stringField(body, "displayName"),
    });
    res.json({ options: result.options });
  }));

  app.post("/api/register/verify", route(async (req, res) => {
    assertWrite(req, deps);
    limit(deps, req, "register-verify", 15);
    const body = objectBody(req);
    const result = await finishRegistration(deps, registrationBody(body), optionalString(body, "nickname"));
    setCookie(res, deps, SESSION_COOKIE, result.session.id, deps.config.sessionAbsoluteMs);
    clearCookie(res, deps, GRANT_COOKIE);
    res.status(201).json({
      user: publicUser(result.user),
      session: publicSession(result.session),
      recoveryCodes: result.recoveryCodes,
    });
  }));

  app.post("/api/login/options", route(async (req, res) => {
    assertWrite(req, deps);
    limit(deps, req, "login-options", 30);
    const body = objectBody(req);
    const username = optionalString(body, "username");
    const result = await beginAuthentication(deps, username);
    res.json({ options: result.options });
  }));

  app.post("/api/login/verify", route(async (req, res) => {
    assertWrite(req, deps);
    limit(deps, req, "login-verify", 30);
    const body = objectBody(req);
    const result = await finishAuthentication(deps, authenticationBody(body));
    setCookie(res, deps, SESSION_COOKIE, result.session.id, deps.config.sessionAbsoluteMs);
    clearCookie(res, deps, GRANT_COOKIE);
    res.json({ user: publicUser(result.user), session: publicSession(result.session) });
  }));

  app.post("/api/logout", route(async (req, res) => {
    assertWrite(req, deps);
    const session = readSession(deps, readCookie(req, SESSION_COOKIE));
    if (session) deps.store.deleteSession(session.id);
    clearCookie(res, deps, SESSION_COOKIE);
    res.json({ ok: true });
  }));

  app.get("/api/me", route(async (req, res) => {
    const { user, session } = requireAccount(deps, req);
    res.json({ user: publicUser(user), session: publicSession(session) });
  }));

  app.get("/api/audit", route(async (req, res) => {
    const { user } = requireAccount(deps, req);
    res.json({ events: deps.store.eventsForUser(user.id, 30) });
  }));

  app.post("/api/authenticators/options", route(async (req, res) => {
    assertWrite(req, deps);
    const { user } = requireAccount(deps, req);
    const result = await beginAddAuthenticator(deps, user);
    res.json({ options: result.options });
  }));

  app.post("/api/authenticators/verify", route(async (req, res) => {
    assertWrite(req, deps);
    const body = objectBody(req);
    const { session } = requireAccount(deps, req);
    const updated = await finishAddAuthenticator(deps, session, registrationBody(body), optionalString(body, "nickname"));
    res.status(201).json({ user: publicUser(updated) });
  }));

  app.patch("/api/authenticators/:id", route(async (req, res) => {
    assertWrite(req, deps);
    const { user } = requireAccount(deps, req);
    const updated = renameAuthenticator(deps, user, routeParam(req.params.id), stringField(objectBody(req), "nickname"));
    res.json({ user: publicUser(updated) });
  }));

  app.delete("/api/authenticators/:id", route(async (req, res) => {
    assertWrite(req, deps);
    const { user, session } = requireAccount(deps, req);
    requireStepUp(deps, session);
    const updated = removeAuthenticator(deps, user, routeParam(req.params.id));
    clearStepUp(deps, session);
    res.json({ user: publicUser(updated) });
  }));

  app.post("/api/step-up/options", route(async (req, res) => {
    assertWrite(req, deps);
    const { user } = requireAccount(deps, req);
    const result = await beginStepUp(deps, user);
    res.json({ options: result.options });
  }));

  app.post("/api/step-up/verify", route(async (req, res) => {
    assertWrite(req, deps);
    const { session } = requireAccount(deps, req);
    const updated = await finishStepUp(deps, session, authenticationBody(objectBody(req)));
    res.json({ session: publicSession(updated) });
  }));

  app.post("/api/recovery-codes/replace", route(async (req, res) => {
    assertWrite(req, deps);
    const { user, session } = requireAccount(deps, req);
    requireStepUp(deps, session);
    const result = replaceRecoveryCodes(deps, user);
    clearStepUp(deps, session);
    res.json({ user: publicUser(result.user), recoveryCodes: result.recoveryCodes });
  }));

  app.post("/api/recover/start", route(async (req, res) => {
    assertWrite(req, deps);
    limit(deps, req, "recover", 8);
    const body = objectBody(req);
    const { grant, replacementCode } = beginRecovery(deps, stringField(body, "username"), stringField(body, "code"));
    clearCookie(res, deps, SESSION_COOKIE);
    setCookie(res, deps, GRANT_COOKIE, grant.id, deps.config.recoveryGrantTtlMs);
    res.json({
      pending: true,
      expiresAt: grant.expiresAt,
      replacementCode,
      message:
        "The recovery code is spent. It did not sign you in. Register a replacement passkey before the grant expires, and store the new code.",
    });
  }));

  app.get("/api/recover/status", route(async (req, res) => {
    const grant = readGrant(deps, readCookie(req, GRANT_COOKIE));
    if (!grant) {
      res.json({ pending: false });
      return;
    }
    const user = deps.store.getUserById(grant.userId);
    res.json({
      pending: true,
      expiresAt: grant.expiresAt,
      username: user?.username ?? null,
      displayName: user?.displayName ?? null,
    });
  }));

  app.post("/api/recover/options", route(async (req, res) => {
    assertWrite(req, deps);
    const grant = requireGrant(deps, req);
    const result = await beginRecoveryEnrollment(deps, grant);
    res.json({ options: result.options });
  }));

  app.post("/api/recover/verify", route(async (req, res) => {
    assertWrite(req, deps);
    const grant = requireGrant(deps, req);
    const body = objectBody(req);
    const result = await finishRecoveryEnrollment(deps, grant, registrationBody(body), optionalString(body, "nickname"));
    clearCookie(res, deps, GRANT_COOKIE);
    setCookie(res, deps, SESSION_COOKIE, result.session.id, deps.config.sessionAbsoluteMs);
    res.status(201).json({
      user: publicUser(result.user),
      session: publicSession(result.session),
      replacementCode: result.replacementCode,
    });
  }));

  app.post("/api/notifications/:id/read", route(async (req, res) => {
    assertWrite(req, deps);
    const { user } = requireAccount(deps, req);
    const id = routeParam(req.params.id);
    deps.store.updateUser(user.id, (current) => {
      const note = current.notifications.find((item) => item.id === id);
      if (note) note.read = true;
    });
    const updated = deps.store.getUserById(user.id);
    res.json({ user: updated ? publicUser(updated) : publicUser(user) });
  }));

  const root = fileURLToPath(new URL("..", import.meta.url));
  if (process.env.NODE_ENV !== "production") {
    app.use(express.static(path.join(root, "web")));
  }
  app.use(express.static(path.join(root, "public")));

  app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (error instanceof HttpError) {
      res.status(error.status).json({ error: error.message, code: error.code });
      return;
    }
    if (error instanceof SyntaxError) {
      res.status(400).json({ error: "The request body was not valid JSON.", code: "validation" });
      return;
    }
    console.error(error);
    res.status(500).json({ error: "The reference server hit an unexpected error.", code: "internal" });
  });

  return app;
}

function routeParam(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? "";
  return value ?? "";
}

function route(handler: (req: Request, res: Response) => Promise<void>) {
  return (req: Request, res: Response, next: NextFunction) => {
    handler(req, res).catch(next);
  };
}

function requireAccount(deps: Deps, req: Request): { user: User; session: Session } {
  const session = readSession(deps, readCookie(req, SESSION_COOKIE));
  if (!session) throw new HttpError(401, "unauthorized", "Sign in with a passkey.");
  const user = deps.store.getUserById(session.userId);
  if (!user) throw new HttpError(401, "unauthorized", "Sign in with a passkey.");
  return { user, session };
}

function requireGrant(deps: Deps, req: Request) {
  const grant = readGrant(deps, readCookie(req, GRANT_COOKIE));
  if (!grant) {
    throw new HttpError(401, "recovery_expired", "The recovery grant expired. Start again with another code.");
  }
  return grant;
}

function requireStepUp(deps: Deps, session: Session): void {
  if (!session.stepUpUntil || session.stepUpUntil < deps.clock()) {
    throw new HttpError(
      403,
      "step_up_required",
      "Confirm with your passkey before removing a passkey or replacing recovery codes.",
    );
  }
}

function clearStepUp(deps: Deps, session: Session): void {
  deps.store.updateSession(session.id, (current) => {
    current.stepUpUntil = null;
  });
}

function assertWrite(req: Request, deps: Deps): void {
  if (req.get("x-passkey-reference") !== "1") {
    throw new HttpError(403, "csrf", "The request is missing the reference client header.");
  }
  const origin = req.get("origin");
  if (origin !== deps.config.origin) {
    throw new HttpError(403, "csrf", "The request origin does not match this relying party.");
  }
}

function limit(deps: Deps, req: Request, bucket: string, max: number): void {
  const ip = req.socket.remoteAddress ?? "unknown";
  if (!deps.limiter.allow(`${bucket}:${ip}`, max, 15 * 60 * 1000)) {
    throw new HttpError(429, "rate_limited", "Too many attempts from this client. Wait and try again.");
  }
}

function objectBody(req: Request): Record<string, unknown> {
  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
    throw new HttpError(400, "validation", "Expected a JSON object.");
  }
  return req.body as Record<string, unknown>;
}

function stringField(body: Record<string, unknown>, key: string): string {
  const value = body[key];
  if (typeof value !== "string" || value.trim() === "") {
    throw new HttpError(400, "validation", `Field “${key}” is required.`);
  }
  return value;
}

function optionalString(body: Record<string, unknown>, key: string): string | undefined {
  const value = body[key];
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string") throw new HttpError(400, "validation", `Field “${key}” must be a string.`);
  return value;
}

function registrationBody(body: Record<string, unknown>): RegistrationResponseJSON {
  const response = body.response;
  if (!response || typeof response !== "object") {
    throw new HttpError(400, "validation", "Expected a WebAuthn registration response.");
  }
  return response as RegistrationResponseJSON;
}

function authenticationBody(body: Record<string, unknown>): AuthenticationResponseJSON {
  const response = body.response;
  if (!response || typeof response !== "object") {
    throw new HttpError(400, "validation", "Expected a WebAuthn assertion.");
  }
  return response as AuthenticationResponseJSON;
}

function readCookie(req: Request, name: string): string | undefined {
  const header = req.get("cookie");
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const [rawName, ...rest] = part.trim().split("=");
    if (rawName === name) return decodeURIComponent(rest.join("="));
  }
  return undefined;
}

function setCookie(res: Response, deps: Deps, name: string, value: string, maxAgeMs: number): void {
  const secure = deps.config.origin.startsWith("https://");
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.floor(maxAgeMs / 1000)}`,
  ];
  if (secure) parts.push("Secure");
  res.append("Set-Cookie", parts.join("; "));
}

function clearCookie(res: Response, deps: Deps, name: string): void {
  const secure = deps.config.origin.startsWith("https://");
  const parts = [`${name}=`, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"];
  if (secure) parts.push("Secure");
  res.append("Set-Cookie", parts.join("; "));
}

function publicUser(user: User) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    createdAt: user.createdAt,
    recoveryCodesRemaining: user.recoveryCodes.filter((code) => !code.usedAt).length,
    notifications: user.notifications.filter((note) => !note.read).slice(0, 8),
    credentials: user.credentials.map((credential) => ({
      id: credential.id,
      nickname: credential.nickname,
      deviceType: credential.deviceType,
      backedUp: credential.backedUp,
      aaguid: credential.aaguid,
      counter: credential.counter,
      transports: credential.transports,
      createdAt: credential.createdAt,
      lastUsedAt: credential.lastUsedAt,
      cloneSuspected: credential.cloneSuspected,
    })),
  };
}

function publicSession(session: Session) {
  return {
    createdAt: session.createdAt,
    lastSeen: session.lastSeen,
    absoluteExpiresAt: session.absoluteExpiresAt,
    stepUpUntil: session.stepUpUntil,
    credentialId: session.credentialId,
    deviceType: session.deviceType,
    backedUp: session.backedUp,
    userVerified: session.userVerified,
  };
}

function publicConfig(config: AppConfig) {
  return {
    demo: true,
    rpId: config.rpId,
    rpName: config.rpName,
    origin: config.origin,
    userVerification: "required" as const,
    residentKey: "required" as const,
    attestation: "none" as const,
    rejectBackupEligible: config.rejectBackupEligible,
    sessionIdleMinutes: Math.round(config.sessionIdleMs / 60000),
    sessionAbsoluteHours: Math.round(config.sessionAbsoluteMs / 3600000),
    maxCredentials: config.maxCredentials,
    recoveryCodeCount: config.recoveryCodeCount,
    maxFailedAttempts: config.maxFailedAttempts,
  };
}
