import assert from "node:assert/strict";
import { test } from "node:test";
import { Client, startApp, type RunningApp } from "./harness.js";
import { VirtualAuthenticator } from "./virtual-authenticator.js";

test("registration options require a discoverable credential and user verification", async () => {
  const app = await startApp();
  try {
    const client = new Client(app);
    const response = await client.post("/api/register/options", {
      username: "ada",
      displayName: "Ada Lovelace",
    });
    assert.equal(response.status, 200);
    const options = asRecord(response.body.options);
    const selection = asRecord(options.authenticatorSelection);
    assert.equal(selection.userVerification, "required");
    assert.equal(selection.residentKey, "required");
    assert.equal(selection.requireResidentKey, true);
    assert.equal(options.attestation, "none");
    assert.equal(asRecord(options.rp).id, "localhost");
    const params = options.pubKeyCredParams as { alg: number }[];
    assert.ok(params.some((param) => param.alg === -7));
    assert.equal(typeof asRecord(options.user).id, "string");
    assert.notEqual(asRecord(options.user).name, asRecord(options.user).id);
  } finally {
    await app.close();
  }
});

test("a passkey can be registered, listed, and used to sign in without a username", async () => {
  const app = await startApp();
  try {
    const client = new Client(app);
    const { authenticator, userHandle, codes } = await registerAccount(client, app, "ada", "Ada Lovelace");
    assert.equal(codes.length, 8);
    assert.match(codes[0] ?? "", /^[a-z2-9]{4}(-[a-z2-9]{4}){3}$/);

    const me = await client.get("/api/me");
    assert.equal(me.status, 200);
    const user = asRecord(me.body.user);
    assert.equal(user.username, "ada");
    const credentials = user.credentials as { nickname: string; deviceType: string }[];
    assert.equal(credentials.length, 1);
    assert.equal(credentials[0]?.nickname, "laptop");
    assert.equal(credentials[0]?.deviceType, "singleDevice");
    const session = asRecord(me.body.session);
    assert.equal(session.userVerified, true);
    assert.equal(session.deviceType, "singleDevice");

    await client.post("/api/logout");
    assert.equal((await client.get("/api/me")).status, 401);

    const anonymous = new Client(app);
    const options = await anonymous.post("/api/login/options", {});
    assert.equal(options.status, 200);
    const loginOptions = asRecord(options.body.options);
    assert.equal(loginOptions.userVerification, "required");
    assert.equal(loginOptions.allowCredentials, undefined);
    const assertion = await authenticator.authenticate({
      challenge: String(loginOptions.challenge),
      userHandle,
    });
    const signedIn = await anonymous.post("/api/login/verify", { response: assertion });
    assert.equal(signedIn.status, 200);
    assert.equal(asRecord(signedIn.body.user).username, "ada");
  } finally {
    await app.close();
  }
});

test("a second passkey can be added and the last passkey cannot be removed", async () => {
  const app = await startApp();
  try {
    const client = new Client(app);
    const first = await registerAccount(client, app, "grace", "Grace Hopper");
    const removal = await client.del(`/api/authenticators/${credentialId(await client.get("/api/me"))}`);
    assert.equal(removal.status, 403);
    assert.equal(removal.body.code, "step_up_required");

    const second = await VirtualAuthenticator.create({ rpId: "localhost", origin: app.origin });
    const addOptions = await client.post("/api/authenticators/options");
    assert.equal(addOptions.status, 200);
    const created = await second.register({ challenge: String(asRecord(addOptions.body.options).challenge) });
    const added = await client.post("/api/authenticators/verify", { response: created, nickname: "key" });
    assert.equal(added.status, 201);
    assert.equal((asRecord(added.body.user).credentials as unknown[]).length, 2);

    const step = await stepUp(client, first.authenticator, first.userHandle);
    assert.equal(step.status, 200);
    const removed = await client.del(`/api/authenticators/${credentialId(added, "laptop")}`);
    assert.equal(removed.status, 200);
    assert.equal((asRecord(removed.body.user).credentials as unknown[]).length, 1);

    const again = await stepUp(client, second, first.userHandle);
    assert.equal(again.status, 200);
    const blocked = await client.del(`/api/authenticators/${credentialId(removed)}`);
    assert.equal(blocked.status, 409);
    assert.equal(blocked.body.code, "last_authenticator");
  } finally {
    await app.close();
  }
});

test("a recovery code opens re-enrollment and does not itself sign the user in", async () => {
  const app = await startApp();
  try {
    const client = new Client(app);
    const account = await registerAccount(client, app, "radia", "Radia Perlman");
    const code = account.codes[0];
    assert.ok(code);
    await client.post("/api/logout");

    const recovering = new Client(app);
    const started = await recovering.post("/api/recover/start", { username: "radia", code });
    assert.equal(started.status, 200);
    assert.equal(started.body.pending, true);
    assert.equal(typeof started.body.replacementCode, "string");
    assert.notEqual(started.body.replacementCode, code);
    assert.equal((await recovering.get("/api/me")).status, 401);

    const replacement = await VirtualAuthenticator.create({ rpId: "localhost", origin: app.origin });
    const options = await recovering.post("/api/recover/options");
    const attestation = await replacement.register({
      challenge: String(asRecord(options.body.options).challenge),
    });
    const finished = await recovering.post("/api/recover/verify", { response: attestation, nickname: "replacement" });
    assert.equal(finished.status, 201);
    assert.equal(asRecord(finished.body.user).username, "radia");
    assert.equal((asRecord(finished.body.user).credentials as unknown[]).length, 2);
    assert.equal((await recovering.get("/api/me")).status, 200);

    const replay = await new Client(app).post("/api/recover/start", { username: "radia", code });
    assert.equal(replay.status, 401);
    assert.equal(replay.body.code, "recovery_failed");

    await recovering.post("/api/logout");
    const withReplacement = new Client(app);
    const next = await withReplacement.post("/api/recover/start", {
      username: "radia",
      code: started.body.replacementCode,
    });
    assert.equal(next.status, 200);
  } finally {
    await app.close();
  }
});

test("username-first sign-in refuses a passkey that belongs to someone else", async () => {
  const app = await startApp();
  try {
    const ada = new Client(app);
    const adaAccount = await registerAccount(ada, app, "ada", "Ada Lovelace");
    const grace = new Client(app);
    await registerAccount(grace, app, "grace", "Grace Hopper");

    const intruder = new Client(app);
    const options = await intruder.post("/api/login/options", { username: "grace" });
    const assertion = await adaAccount.authenticator.authenticate({
      challenge: String(asRecord(options.body.options).challenge),
      userHandle: adaAccount.userHandle,
    });
    const result = await intruder.post("/api/login/verify", { response: assertion });
    assert.equal(result.status, 401);
    assert.equal((await intruder.get("/api/me")).status, 401);
  } finally {
    await app.close();
  }
});

async function registerAccount(client: Client, app: RunningApp, username: string, displayName: string) {
  const authenticator = await VirtualAuthenticator.create({ rpId: "localhost", origin: app.origin });
  const options = await client.post("/api/register/options", { username, displayName });
  assert.equal(options.status, 200);
  const creation = asRecord(options.body.options);
  const userHandle = String(asRecord(creation.user).id);
  const attestation = await authenticator.register({ challenge: String(creation.challenge) });
  const verified = await client.post("/api/register/verify", { response: attestation, nickname: "laptop" });
  assert.equal(verified.status, 201, JSON.stringify(verified.body));
  const codes = verified.body.recoveryCodes as string[];
  return { authenticator, userHandle, codes };
}

async function stepUp(client: Client, authenticator: VirtualAuthenticator, userHandle: string) {
  const options = await client.post("/api/step-up/options");
  assert.equal(options.status, 200);
  const assertion = await authenticator.authenticate({
    challenge: String(asRecord(options.body.options).challenge),
    userHandle,
  });
  return client.post("/api/step-up/verify", { response: assertion });
}

function credentialId(response: { body: Record<string, unknown> }, nickname?: string): string {
  const user = asRecord(response.body.user);
  const credentials = user.credentials as { id: string; nickname: string }[];
  const found = nickname ? credentials.find((credential) => credential.nickname === nickname) : credentials[0];
  assert.ok(found);
  return found.id;
}

function asRecord(value: unknown): Record<string, unknown> {
  assert.ok(value && typeof value === "object");
  return value as Record<string, unknown>;
}
