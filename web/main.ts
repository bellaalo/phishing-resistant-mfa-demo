import { browserSupportsWebAuthn, startAuthentication, startRegistration } from "@simplewebauthn/browser";

type Json = Record<string, unknown>;
type CodesMode = "enroll" | "replace" | "recover";

const views = ["home", "register", "ceremony", "codes", "recover", "dashboard"] as const;
type View = (typeof views)[number];

let codesMode: CodesMode = "enroll";

const byId = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing #${id}`);
  return element as T;
};

function show(view: View): void {
  for (const name of views) {
    byId<HTMLElement>(`view-${name}`).hidden = name !== view;
  }
  clearError();
}

function clearError(): void {
  const error = byId<HTMLElement>("global-error");
  error.hidden = true;
  error.textContent = "";
}

function showError(message: string): void {
  const error = byId<HTMLElement>("global-error");
  error.hidden = false;
  error.textContent = message;
}

async function api(path: string, method = "GET", body?: Json): Promise<Json> {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: {
      "content-type": "application/json",
      "x-passkey-reference": "1",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const payload = (await response.json().catch(() => ({}))) as Json;
  if (!response.ok) {
    throw new Error(typeof payload.error === "string" ? payload.error : "The request failed.");
  }
  return payload;
}

function setSteps(labels: string[], current: number): void {
  const list = byId<HTMLOListElement>("ceremony-steps");
  list.replaceChildren();
  labels.forEach((label, index) => {
    const item = document.createElement("li");
    item.textContent = label;
    if (index < current) item.className = "done";
    if (index === current) item.className = "current";
    list.append(item);
  });
}

function ceremonyError(error: unknown): void {
  const node = byId<HTMLElement>("ceremony-error");
  node.hidden = false;
  node.textContent = webAuthnMessage(error);
}

function webAuthnMessage(error: unknown): string {
  if (error instanceof Error) {
    if (error.name === "NotAllowedError") return "The passkey prompt was cancelled or timed out.";
    if (error.name === "InvalidStateError") {
      return "This authenticator already has a passkey for this site. Try a different device or security key.";
    }
    if (error.name === "NotSupportedError") return "This browser cannot use passkeys.";
    return error.message;
  }
  return "The passkey ceremony stopped.";
}

async function boot(): Promise<void> {
  if (!browserSupportsWebAuthn()) {
    const warning = byId<HTMLElement>("support-warning");
    warning.hidden = false;
    warning.textContent = "This browser has no WebAuthn API. Use a current Chromium, Firefox, or Safari to run the ceremony.";
  }
  const config = await api("/api/config");
  renderPolicy(config);
  const metrics = await api("/api/metrics");
  byId("instance-counts").textContent = `This instance: ${String(metrics.accounts)} account(s), ${String(metrics.credentials)} passkey(s).`;
  const me = await fetch("/api/me", { credentials: "same-origin" });
  if (me.ok) {
    renderDashboard((await me.json()) as Json);
    return;
  }
  show("home");
}

function renderPolicy(config: Json): void {
  const list = byId<HTMLDListElement>("policy");
  const rows: [string, string][] = [
    ["RP ID", String(config.rpId)],
    ["User verification", String(config.userVerification)],
    ["Resident key", String(config.residentKey)],
    ["Attestation", String(config.attestation)],
    ["Synced passkeys", config.rejectBackupEligible ? "refused" : "accepted"],
  ];
  list.replaceChildren();
  for (const [term, value] of rows) {
    const wrap = document.createElement("div");
    const dt = document.createElement("dt");
    dt.textContent = term;
    const dd = document.createElement("dd");
    dd.textContent = value;
    wrap.append(dt, dd);
    list.append(wrap);
  }
}

async function runRegistration(username: string, displayName: string): Promise<void> {
  show("ceremony");
  byId("ceremony-title").textContent = "Create a passkey";
  byId<HTMLElement>("ceremony-error").hidden = true;
  const labels = [
    "Ask this relying party for a challenge.",
    "Create a passkey in the authenticator. User verification is required.",
    "Send the attestation back. The server checks origin, RP ID, and the UV flag.",
  ];
  setSteps(labels, 0);
  try {
    const started = await api("/api/register/options", "POST", { username, displayName });
    setSteps(labels, 1);
    const attestation = await startRegistration({ optionsJSON: started.options as never });
    setSteps(labels, 2);
    const verified = await api("/api/register/verify", "POST", { response: attestation as unknown as Json, nickname: "This device" });
    setSteps(labels, 3);
    showCodes((verified.recoveryCodes as string[]) ?? [], "enroll");
  } catch (error) {
    ceremonyError(error);
  }
}

async function runSignIn(username?: string): Promise<void> {
  show("ceremony");
  byId("ceremony-title").textContent = username ? `Sign in as ${username}` : "Sign in with a passkey";
  byId<HTMLElement>("ceremony-error").hidden = true;
  const labels = [
    "Ask this relying party for a challenge.",
    "Sign the challenge with a passkey. User verification is required.",
    "The server checks the signature, origin, RP ID, UV flag, and signature counter.",
  ];
  setSteps(labels, 0);
  try {
    const body: Json = {};
    if (username) body.username = username;
    const started = await api("/api/login/options", "POST", body);
    setSteps(labels, 1);
    const assertion = await startAuthentication({ optionsJSON: started.options as never });
    setSteps(labels, 2);
    const verified = await api("/api/login/verify", "POST", { response: assertion as unknown as Json });
    setSteps(labels, 3);
    renderDashboard(verified);
  } catch (error) {
    ceremonyError(error);
  }
}

async function runAddPasskey(): Promise<void> {
  show("ceremony");
  byId("ceremony-title").textContent = "Add a passkey";
  byId<HTMLElement>("ceremony-error").hidden = true;
  const labels = [
    "Confirm you already have a passkey session.",
    "Create another passkey. Existing credentials are excluded.",
    "Store the new public key on this account.",
  ];
  setSteps(labels, 0);
  try {
    const started = await api("/api/authenticators/options", "POST", {});
    setSteps(labels, 1);
    const attestation = await startRegistration({ optionsJSON: started.options as never });
    setSteps(labels, 2);
    await api("/api/authenticators/verify", "POST", { response: attestation as unknown as Json });
    await refreshDashboard();
  } catch (error) {
    ceremonyError(error);
  }
}

async function confirmStepUp(): Promise<void> {
  show("ceremony");
  byId("ceremony-title").textContent = "Confirm with your passkey";
  byId<HTMLElement>("ceremony-error").hidden = true;
  const labels = ["Ask for a fresh challenge.", "Sign it. This confirmation lasts five minutes and is used once."];
  setSteps(labels, 0);
  const started = await api("/api/step-up/options", "POST", {});
  setSteps(labels, 1);
  const assertion = await startAuthentication({ optionsJSON: started.options as never });
  await api("/api/step-up/verify", "POST", { response: assertion as unknown as Json });
  setSteps(labels, 2);
}

async function runReplaceCodes(): Promise<void> {
  try {
    await confirmStepUp();
    const replaced = await api("/api/recovery-codes/replace", "POST", {});
    showCodes((replaced.recoveryCodes as string[]) ?? [], "replace");
  } catch (error) {
    ceremonyError(error);
    show("ceremony");
  }
}

async function runRemove(id: string): Promise<void> {
  try {
    await confirmStepUp();
    await api(`/api/authenticators/${encodeURIComponent(id)}`, "DELETE");
    await refreshDashboard();
  } catch (error) {
    ceremonyError(error);
    show("ceremony");
  }
}

async function runRecovery(username: string, code: string): Promise<void> {
  try {
    const started = await api("/api/recover/start", "POST", { username, code });
    const replacement = typeof started.replacementCode === "string" ? [started.replacementCode] : [];
    showCodes(replacement, "recover");
  } catch (error) {
    showError(error instanceof Error ? error.message : "Recovery could not be completed.");
  }
}

async function finishRecoveryPasskey(): Promise<void> {
  show("ceremony");
  byId("ceremony-title").textContent = "Register a replacement passkey";
  byId<HTMLElement>("ceremony-error").hidden = true;
  const labels = [
    "The recovery grant can register a passkey. It is not a signed-in session.",
    "Create the passkey.",
    "The server opens a normal passkey session only after the new credential verifies.",
  ];
  setSteps(labels, 0);
  try {
    const started = await api("/api/recover/options", "POST", {});
    setSteps(labels, 1);
    const attestation = await startRegistration({ optionsJSON: started.options as never });
    setSteps(labels, 2);
    const verified = await api("/api/recover/verify", "POST", { response: attestation as unknown as Json, nickname: "Replacement" });
    setSteps(labels, 3);
    renderDashboard(verified);
  } catch (error) {
    ceremonyError(error);
  }
}

function showCodes(codes: string[], mode: CodesMode): void {
  codesMode = mode;
  const titles: Record<CodesMode, string> = {
    enroll: "Save your recovery codes",
    replace: "Save the new recovery codes",
    recover: "Store the replacement code, then create a passkey",
  };
  const leads: Record<CodesMode, string> = {
    enroll: "These eight codes are the only fallback on this demo. Each is 80 bits, stored as a salted PBKDF2 hash. A code does not sign you in.",
    replace: "Earlier codes no longer work. Store this set offline.",
    recover: "The code you typed is spent. You are not signed in. After you store the replacement, create a passkey to finish recovery.",
  };
  byId("codes-title").textContent = titles[mode];
  byId("codes-lead").textContent = leads[mode];
  const list = byId<HTMLUListElement>("code-list");
  list.replaceChildren();
  for (const code of codes) {
    const item = document.createElement("li");
    item.textContent = code;
    item.dataset.testid = "recovery-code";
    list.append(item);
  }
  const ack = byId<HTMLInputElement>("codes-ack");
  ack.checked = false;
  const button = byId<HTMLButtonElement>("codes-continue");
  button.disabled = true;
  button.textContent = mode === "recover" ? "Create a replacement passkey" : "Continue";
  show("codes");
}

function renderDashboard(payload: Json): void {
  const user = payload.user as Json;
  byId("dash-username").textContent = String(user.username);
  byId("dash-name").textContent = String(user.displayName);
  const session = payload.session as Json | undefined;
  const assurance = byId("assurance");
  if (session) {
    const bound = session.deviceType === "multiDevice" ? "syncable (backup eligible)" : "device-bound signal (backup eligibility false)";
    assurance.textContent = `Signed in with a passkey. User verification was required, so this session is the phishing-resistant AAL2 option this reference demonstrates. The passkey reported ${bound}. This is not an AAL3 claim: synced keys are exportable, and this server is not FIPS 140 validated.`;
  } else {
    assurance.textContent = "Signed in with a passkey.";
  }
  renderNotes((user.notifications as Json[]) ?? []);
  renderPasskeys((user.credentials as Json[]) ?? []);
  const remaining = Number(user.recoveryCodesRemaining ?? 0);
  byId("codes-remaining").textContent = `${remaining} unused recovery code${remaining === 1 ? "" : "s"}.`;
  void loadAudit();
  show("dashboard");
}

function renderNotes(notes: Json[]): void {
  const host = byId("notes");
  host.replaceChildren();
  for (const note of notes) {
    const row = document.createElement("div");
    row.className = "note";
    const text = document.createElement("p");
    text.textContent = String(note.message);
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.className = "text";
    dismiss.textContent = "Dismiss";
    dismiss.addEventListener("click", () => {
      void api(`/api/notifications/${encodeURIComponent(String(note.id))}/read`, "POST", {}).then(() => refreshDashboard());
    });
    row.append(text, dismiss);
    host.append(row);
  }
}

function renderPasskeys(credentials: Json[]): void {
  const host = byId("authenticators");
  host.replaceChildren();
  if (credentials.length === 0) {
    host.textContent = "No passkeys.";
    return;
  }
  for (const credential of credentials) {
    const article = document.createElement("article");
    article.className = "passkey";
    article.dataset.testid = "authenticator";
    const title = document.createElement("h3");
    title.textContent = String(credential.nickname);
    const badges = document.createElement("p");
    const kind = document.createElement("span");
    kind.className = "badge";
    kind.textContent = credential.deviceType === "multiDevice" ? "Syncable" : "Device-bound signal";
    badges.append(kind);
    if (credential.backedUp) {
      const backed = document.createElement("span");
      backed.className = "badge";
      backed.textContent = "Backed up";
      badges.append(backed);
    }
    if (credential.cloneSuspected) {
      const blocked = document.createElement("span");
      blocked.className = "badge warn";
      blocked.textContent = "Blocked";
      badges.append(blocked);
    }
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.append(
      line(`AAGUID ${String(credential.aaguid)}`),
      line(`Counter ${String(credential.counter)}`),
      line(`Added ${String(credential.createdAt)}`),
      line(`Last used ${credential.lastUsedAt ? String(credential.lastUsedAt) : "not yet"}`),
      line(`Transports ${(credential.transports as string[] | undefined)?.join(", ") || "unspecified"}`),
    );
    const rename = document.createElement("form");
    rename.className = "rename";
    const input = document.createElement("input");
    input.type = "text";
    input.value = String(credential.nickname);
    input.maxLength = 40;
    input.setAttribute("aria-label", "Passkey name");
    const save = document.createElement("button");
    save.type = "submit";
    save.className = "ghost";
    save.textContent = "Rename";
    rename.append(input, save);
    rename.addEventListener("submit", (event) => {
      event.preventDefault();
      void api(`/api/authenticators/${encodeURIComponent(String(credential.id))}`, "PATCH", { nickname: input.value })
        .then(() => refreshDashboard())
        .catch((error: unknown) => showError(error instanceof Error ? error.message : "Rename failed."));
    });
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "text";
    remove.dataset.testid = "remove-passkey";
    remove.textContent = credentials.length < 2 ? "Add another passkey before removing this one" : "Remove";
    remove.disabled = credentials.length < 2;
    remove.addEventListener("click", () => {
      void runRemove(String(credential.id));
    });
    article.append(title, badges, meta, rename, remove);
    host.append(article);
  }
}

function line(text: string): HTMLParagraphElement {
  const paragraph = document.createElement("p");
  paragraph.textContent = text;
  return paragraph;
}

async function loadAudit(): Promise<void> {
  const payload = await api("/api/audit");
  const list = byId<HTMLOListElement>("audit");
  list.replaceChildren();
  for (const event of (payload.events as Json[]) ?? []) {
    const item = document.createElement("li");
    const when = document.createElement("time");
    when.dateTime = String(event.at);
    when.textContent = String(event.at);
    item.append(when, document.createTextNode(`${String(event.kind)} — ${String(event.detail)}`));
    list.append(item);
  }
}

async function refreshDashboard(): Promise<void> {
  const me = await api("/api/me");
  renderDashboard(me);
}

function wire(): void {
  byId<HTMLButtonElement>("show-register").addEventListener("click", () => show("register"));
  byId<HTMLButtonElement>("sign-in").addEventListener("click", () => {
    void runSignIn();
  });
  byId<HTMLButtonElement>("show-username").addEventListener("click", () => {
    byId<HTMLFormElement>("username-form").hidden = false;
  });
  byId<HTMLFormElement>("username-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const username = byId<HTMLInputElement>("login-username").value;
    void runSignIn(username);
  });
  byId<HTMLButtonElement>("show-recover").addEventListener("click", () => show("recover"));
  document.querySelectorAll<HTMLButtonElement>("[data-back]").forEach((button) => {
    button.addEventListener("click", () => show("home"));
  });
  byId<HTMLButtonElement>("ceremony-back").addEventListener("click", () => {
    void boot();
  });
  byId<HTMLFormElement>("register-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void runRegistration(byId<HTMLInputElement>("reg-username").value, byId<HTMLInputElement>("reg-display").value);
  });
  byId<HTMLFormElement>("recover-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void runRecovery(byId<HTMLInputElement>("recover-username").value, byId<HTMLInputElement>("recover-code").value);
  });
  const ack = byId<HTMLInputElement>("codes-ack");
  ack.addEventListener("change", () => {
    byId<HTMLButtonElement>("codes-continue").disabled = !ack.checked;
  });
  byId<HTMLButtonElement>("codes-continue").addEventListener("click", () => {
    if (codesMode === "recover") {
      void finishRecoveryPasskey();
      return;
    }
    void refreshDashboard();
  });
  byId<HTMLButtonElement>("add-passkey").addEventListener("click", () => {
    void runAddPasskey();
  });
  byId<HTMLButtonElement>("replace-codes").addEventListener("click", () => {
    void runReplaceCodes();
  });
  byId<HTMLButtonElement>("sign-out").addEventListener("click", () => {
    void api("/api/logout", "POST", {}).then(() => show("home"));
  });
}

wire();
void boot();
