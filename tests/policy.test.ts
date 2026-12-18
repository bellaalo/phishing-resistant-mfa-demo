import assert from "node:assert/strict";
import { test } from "node:test";
import { generateRecoveryCodeSet, normalizeRecoveryCode, verifyRecoveryCode } from "../src/recovery-codes.js";
import { randomBytes } from "node:crypto";
import { Client, startApp, type RunningApp } from "./harness.js";
import { VirtualAuthenticator } from "./virtual-authenticator.js";

test("saved recovery codes are 80 bits, single-use, and stored only as a salted PBKDF2 hash", () => {
  const pepper = randomBytes(32);
  const { plaintext, records } = generateRecoveryCodeSet(4, 1_000, pepper);
  assert.equal(plaintext.length, 4);
  for (const code of plaintext) {
    assert.equal(normalizeRecoveryCode(code).length, 16);
    assert.equal(records.some((record) => record.hash.includes(code)), false);
    assert.equal(recordHas(records, code), false);
  }
  const first = plaintext[0];
  assert.ok(first);
  const matched = verifyRecoveryCode(records, first.toUpperCase(), pepper);
  assert.ok(matched);
  assert.equal(verifyRecoveryCode(records, "not-a-real-code-at-all", pepper), undefined);
  const spent = records.map((record) => (record.id === matched?.id ? { ...record, usedAt: "now" } : record));
  assert.equal(verifyRecoveryCode(spent, first, pepper), undefined);
});

test("user verification, origin, and rpId are enforced, and a challenge cannot be replayed", async () => {
  const app = await startApp();
  try {
    const authenticator = await VirtualAuthenticator.create({ rpId: "localhost", origin: app.origin });
    const rejectedUv = await attemptRegistration(app, authenticator, { userVerified: false });
    assert.equal(rejectedUv.status, 401);
    const rejectedOrigin = await attemptRegistration(app, authenticator, { origin: "https://evil.example" });
    assert.equal(rejectedOrigin.status, 401);
    const rejectedRp = await attemptRegistration(app, authenticator, { rpId: "evil.example" });
    assert.equal(rejectedRp.status, 401);

    const client = new Client(app);
    const options = await client.post("/api/register/options", { username: "ada", displayName: "Ada Lovelace" });
    const challenge = String(asRecord(options.body.options).challenge);
    const good = await authenticator.register({ challenge });
    const created = await client.post("/api/register/verify", { response: good, nickname: "laptop" });
    assert.equal(created.status, 201);
    const replay = await client.post("/api/register/verify", { response: good, nickname: "laptop" });
    assert.equal(replay.status, 400);
    assert.equal(replay.body.code, "challenge");
  } finally {
    await app.close();
  }
});

test("a signature counter that does not increase blocks the credential; a counter that stays at zero does not", async () => {
  const app = await startApp();
  try {
    const cloning = new Client(app);
    const cloner = await VirtualAuthenticator.create({
      rpId: "localhost",
      origin: app.origin,
      signCountStart: 1,
    });
    const ada = await registerWith(cloning, cloner, "ada", "Ada Lovelace");
    await cloning.post("/api/logout");
    const first = await signIn(new Client(app), cloner, { signCount: 2, userHandle: ada.userHandle });
    assert.equal(first.status, 200);
    await first.client.post("/api/logout");
    const cloned = await signIn(new Client(app), cloner, { signCount: 2, userHandle: ada.userHandle });
    assert.equal(cloned.status, 401);
    assert.equal(cloned.body.code, "counter_regressed");

    const appleLike = new Client(app);
    const touch = await VirtualAuthenticator.create({ rpId: "localhost", origin: app.origin, signCountStart: 0 });
    const registered = await registerWith(appleLike, touch, "grace", "Grace Hopper");
    await appleLike.post("/api/logout");
    const once = await signIn(new Client(app), touch, { signCount: 0, userHandle: registered.userHandle });
    assert.equal(once.status, 200);
    await once.client.post("/api/logout");
    const twice = await signIn(new Client(app), touch, { signCount: 0, userHandle: registered.userHandle });
    assert.equal(twice.status, 200);
  } finally {
    await app.close();
  }
});

test("synced passkeys are refused when the instance asks for a device-bound signal", async () => {
  const app = await startApp({ rejectBackupEligible: true });
  try {
    const client = new Client(app);
    const options = await client.post("/api/register/options", { username: "ada", displayName: "Ada Lovelace" });
    const authenticator = await VirtualAuthenticator.create({
      rpId: "localhost",
      origin: app.origin,
      backupEligible: true,
      backedUp: true,
    });
    const attestation = await authenticator.register({
      challenge: String(asRecord(options.body.options).challenge),
    });
    const rejected = await client.post("/api/register/verify", { response: attestation });
    assert.equal(rejected.status, 400);
    assert.equal(rejected.body.code, "backup_eligible");
  } finally {
    await app.close();
  }
});

test("repeated recovery failures lock the account, and an idle session expires", async () => {
  const app = await startApp({ maxFailedAttempts: 3, sessionIdleMs: 1_000 });
  try {
    const client = new Client(app);
    const authenticator = await VirtualAuthenticator.create({ rpId: "localhost", origin: app.origin });
    await registerWith(client, authenticator, "ada", "Ada Lovelace");
    await client.post("/api/logout");

    for (let attempt = 0; attempt < 3; attempt += 1) {
      const failed = await new Client(app).post("/api/recover/start", {
        username: "ada",
        code: "zzzz-zzzz-zzzz-zzzz",
      });
      assert.equal(failed.status, 401);
    }
    const locked = await new Client(app).post("/api/recover/start", {
      username: "ada",
      code: "zzzz-zzzz-zzzz-zzzz",
    });
    assert.equal(locked.status, 423);
    assert.equal(locked.body.code, "locked");

    const fresh = await startApp({ sessionIdleMs: 1_000 });
    try {
      const signedIn = new Client(fresh);
      const account = await registerWith(
        signedIn,
        await VirtualAuthenticator.create({ rpId: "localhost", origin: fresh.origin }),
        "grace",
        "Grace Hopper",
      );
      assert.equal((await signedIn.get("/api/me")).status, 200);
      fresh.clock.now += 2_000;
      assert.equal((await signedIn.get("/api/me")).status, 401);
      void account;
    } finally {
      await fresh.close();
    }
  } finally {
    await app.close();
  }
});

test("the reference banner fields are public and writes without the client header are refused", async () => {
  const app = await startApp();
  try {
    const config = await fetch(`${app.baseUrl}/api/config`);
    const body = (await config.json()) as { demo: boolean; userVerification: string; residentKey: string };
    assert.equal(body.demo, true);
    assert.equal(body.userVerification, "required");
    assert.equal(body.residentKey, "required");
    const response = await fetch(`${app.baseUrl}/api/register/options`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: app.origin },
      body: JSON.stringify({ username: "ada", displayName: "Ada Lovelace" }),
    });
    assert.equal(response.status, 403);
  } finally {
    await app.close();
  }
});

async function registerWith(client: Client, authenticator: VirtualAuthenticator, username: string, displayName: string) {
  const options = await client.post("/api/register/options", { username, displayName });
  assert.equal(options.status, 200, JSON.stringify(options.body));
  const creation = asRecord(options.body.options);
  const attestation = await authenticator.register({ challenge: String(creation.challenge) });
  const verified = await client.post("/api/register/verify", { response: attestation, nickname: "laptop" });
  assert.equal(verified.status, 201, JSON.stringify(verified.body));
  return { userHandle: String(asRecord(creation.user).id) };
}

let registrationSequence = 0;

async function attemptRegistration(
  app: RunningApp,
  authenticator: VirtualAuthenticator,
  tweak: { userVerified?: boolean; origin?: string; rpId?: string },
) {
  registrationSequence += 1;
  const client = new Client(app);
  const options = await client.post("/api/register/options", {
    username: `user${registrationSequence}${Date.now()}`,
    displayName: "Test User",
  });
  assert.equal(options.status, 200, JSON.stringify(options.body));
  const attestation = await authenticator.register({
    challenge: String(asRecord(options.body.options).challenge),
    ...tweak,
  });
  return client.post("/api/register/verify", { response: attestation });
}

async function signIn(
  client: Client,
  authenticator: VirtualAuthenticator,
  input: { signCount?: number; userHandle: string },
) {
  const options = await client.post("/api/login/options", {});
  assert.equal(options.status, 200, JSON.stringify(options.body));
  const assertion = await authenticator.authenticate({
    challenge: String(asRecord(options.body.options).challenge),
    userHandle: input.userHandle ?? "ignored-if-absent",
    signCount: input.signCount,
  });
  const result = await client.post("/api/login/verify", { response: assertion });
  return { ...result, client };
}

function asRecord(value: unknown): Record<string, unknown> {
  assert.ok(value && typeof value === "object");
  return value as Record<string, unknown>;
}

function recordHas(records: { hash: string; salt: string }[], code: string): boolean {
  return records.some((record) => record.hash.includes(code) || record.salt.includes(code));
}
