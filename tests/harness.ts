import { once } from "node:events";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config.js";
import type { Clock } from "../src/rate-limit.js";
import { createStore } from "../src/store.js";

export function testConfig(origin: string, overrides: Partial<AppConfig> = {}): AppConfig {
  return {
    rpName: "Passkey Reference",
    rpId: "localhost",
    origin,
    challengeTtlMs: 5 * 60 * 1000,
    sessionAbsoluteMs: 12 * 60 * 60 * 1000,
    sessionIdleMs: 60 * 60 * 1000,
    stepUpTtlMs: 5 * 60 * 1000,
    recoveryGrantTtlMs: 10 * 60 * 1000,
    maxFailedAttempts: 8,
    lockoutMs: 15 * 60 * 1000,
    rejectBackupEligible: false,
    pbkdf2Iterations: 1_000,
    maxCredentials: 10,
    recoveryCodeCount: 8,
    ...overrides,
  };
}

export interface RunningApp {
  baseUrl: string;
  origin: string;
  config: AppConfig;
  clock: { now: number };
  close(): Promise<void>;
}

export async function startApp(overrides: Partial<AppConfig> = {}, start = 1_700_000_000_000): Promise<RunningApp> {
  const clock = { now: start };
  const config = testConfig("http://127.0.0.1", overrides);
  const app = createApp({
    config,
    store: createStore(),
    clock: () => clock.now,
  });
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address() as AddressInfo;
  config.origin = `http://127.0.0.1:${address.port}`;
  return {
    baseUrl: config.origin,
    origin: config.origin,
    config,
    clock,
    close: () => closeServer(server),
  };
}

export class Client {
  readonly cookies = new Map<string, string>();

  constructor(private readonly app: RunningApp) {}

  async post(path: string, body?: unknown): Promise<{ status: number; body: Json }> {
    return this.send("POST", path, body);
  }

  async get(path: string): Promise<{ status: number; body: Json }> {
    return this.send("GET", path);
  }

  async patch(path: string, body?: unknown): Promise<{ status: number; body: Json }> {
    return this.send("PATCH", path, body);
  }

  async del(path: string): Promise<{ status: number; body: Json }> {
    return this.send("DELETE", path);
  }

  private async send(method: string, path: string, body?: unknown): Promise<{ status: number; body: Json }> {
    const headers: Record<string, string> = {
      origin: this.app.origin,
      "x-passkey-reference": "1",
    };
    if (this.cookies.size > 0) {
      headers.cookie = [...this.cookies].map(([name, value]) => `${name}=${encodeURIComponent(value)}`).join("; ");
    }
    if (body !== undefined) headers["content-type"] = "application/json";
    const response = await fetch(`${this.app.baseUrl}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    for (const cookie of response.headers.getSetCookie()) {
      const [pair, ...attrs] = cookie.split(";").map((part) => part.trim());
      const eq = pair?.indexOf("=") ?? -1;
      if (!pair || eq < 0) continue;
      const name = pair.slice(0, eq);
      const value = decodeURIComponent(pair.slice(eq + 1));
      const cleared = attrs.some((attr) => attr.toLowerCase() === "max-age=0");
      if (cleared || value === "") this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    const text = await response.text();
    return { status: response.status, body: text ? (JSON.parse(text) as Json) : {} };
  }
}

type Json = Record<string, unknown>;

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}
