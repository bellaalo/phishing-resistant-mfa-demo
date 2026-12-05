import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import type {
  AuditEvent,
  Challenge,
  Credential,
  Database,
  RecoveryGrant,
  Session,
  User,
} from "./types.js";

export interface Store {
  readonly pepper: Buffer;
  getUserById(id: string): User | undefined;
  getUserByUsername(username: string): User | undefined;
  findCredential(credentialId: string): { user: User; credential: Credential } | undefined;
  insertUser(user: User): void;
  updateUser(id: string, mutate: (user: User) => void): User;
  saveChallenge(challenge: Challenge): void;
  takeChallenge(challenge: string): Challenge | undefined;
  saveSession(session: Session): void;
  getSession(id: string): Session | undefined;
  updateSession(id: string, mutate: (session: Session) => void): Session | undefined;
  deleteSession(id: string): void;
  saveGrant(grant: RecoveryGrant): void;
  getGrant(id: string): RecoveryGrant | undefined;
  deleteGrant(id: string): void;
  addEvent(event: Omit<AuditEvent, "id" | "at">): AuditEvent;
  eventsForUser(userId: string, limit: number): AuditEvent[];
  counts(): {
    accounts: number;
    credentials: number;
    accountsWithTwoOrMorePasskeys: number;
    recoveryEvents: number;
    authenticationSuccesses: number;
    authenticationFailures: number;
  };
}

const EMPTY: Database = { users: [], challenges: [], sessions: [], grants: [], events: [] };

export function createStore(filePath?: string): Store {
  const pepper = loadPepper(filePath);
  let db = loadDatabase(filePath);

  const persist = (): void => {
    if (!filePath) return;
    const directory = path.dirname(filePath);
    mkdirSync(directory, { recursive: true });
    const temporary = `${filePath}.${process.pid}.tmp`;
    writeFileSync(temporary, JSON.stringify(db), "utf8");
    renameSync(temporary, filePath);
  };

  return {
    pepper,
    getUserById(id) {
      return db.users.find((user) => user.id === id);
    },
    getUserByUsername(username) {
      return db.users.find((user) => user.username === username);
    },
    findCredential(credentialId) {
      for (const user of db.users) {
        const credential = user.credentials.find((item) => item.id === credentialId);
        if (credential) return { user, credential };
      }
      return undefined;
    },
    insertUser(user) {
      if (db.users.some((existing) => existing.username === user.username)) {
        throw new Error("username already stored");
      }
      db.users.push(user);
      persist();
    },
    updateUser(id, mutate) {
      const user = db.users.find((item) => item.id === id);
      if (!user) throw new Error(`unknown user ${id}`);
      mutate(user);
      persist();
      return user;
    },
    saveChallenge(challenge) {
      const now = Date.now();
      db.challenges = db.challenges.filter((item) => item.expiresAt > now && item.challenge !== challenge.challenge);
      db.challenges.push(challenge);
      persist();
    },
    takeChallenge(challenge) {
      const index = db.challenges.findIndex((item) => item.challenge === challenge);
      const found = index >= 0 ? db.challenges[index] : undefined;
      if (!found) return undefined;
      db.challenges.splice(index, 1);
      persist();
      return found;
    },
    saveSession(session) {
      db.sessions = db.sessions.filter((item) => item.id !== session.id);
      db.sessions.push(session);
      persist();
    },
    getSession(id) {
      return db.sessions.find((session) => session.id === id);
    },
    updateSession(id, mutate) {
      const session = db.sessions.find((item) => item.id === id);
      if (!session) return undefined;
      mutate(session);
      persist();
      return session;
    },
    deleteSession(id) {
      db.sessions = db.sessions.filter((session) => session.id !== id);
      persist();
    },
    saveGrant(grant) {
      db.grants = db.grants.filter((item) => item.id !== grant.id);
      db.grants.push(grant);
      persist();
    },
    getGrant(id) {
      return db.grants.find((grant) => grant.id === id);
    },
    deleteGrant(id) {
      db.grants = db.grants.filter((grant) => grant.id !== id);
      persist();
    },
    addEvent(event) {
      const stored: AuditEvent = {
        id: randomUUID(),
        at: new Date().toISOString(),
        ...event,
      };
      db.events.push(stored);
      if (db.events.length > 1000) db.events.splice(0, db.events.length - 1000);
      persist();
      console.log(
        JSON.stringify({
          ts: stored.at,
          source: "passkey-reference",
          kind: stored.kind,
          user: stored.username,
          detail: stored.detail,
        }),
      );
      return stored;
    },
    eventsForUser(userId, limit) {
      return db.events.filter((event) => event.userId === userId).slice(-limit).reverse();
    },
    counts() {
      const credentials = db.users.reduce((sum, user) => sum + user.credentials.length, 0);
      const accountsWithTwoOrMorePasskeys = db.users.filter((user) => user.credentials.length >= 2).length;
      const tally = (kind: string) => db.events.filter((event) => event.kind === kind).length;
      return {
        accounts: db.users.length,
        credentials,
        accountsWithTwoOrMorePasskeys,
        recoveryEvents: tally("recovery_completed"),
        authenticationSuccesses: tally("authentication_succeeded"),
        authenticationFailures: tally("authentication_failed") + tally("recovery_failed"),
      };
    },
  };
}

function loadDatabase(filePath: string | undefined): Database {
  if (!filePath || !existsSync(filePath)) return structuredClone(EMPTY);
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (!parsed || typeof parsed !== "object") return structuredClone(EMPTY);
  const record = parsed as Partial<Database>;
  return {
    users: record.users ?? [],
    challenges: record.challenges ?? [],
    sessions: record.sessions ?? [],
    grants: record.grants ?? [],
    events: record.events ?? [],
  };
}

function loadPepper(filePath: string | undefined): Buffer {
  if (!filePath) return randomBytes(32);
  const pepperPath = `${filePath}.pepper`;
  if (existsSync(pepperPath)) return readFileSync(pepperPath);
  mkdirSync(path.dirname(filePath), { recursive: true });
  const pepper = randomBytes(32);
  writeFileSync(pepperPath, pepper, { mode: 0o600 });
  return pepper;
}
