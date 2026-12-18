/** Domain records for the reference relying party. */

export type DeviceType = "singleDevice" | "multiDevice";

export type ChallengePurpose = "register" | "authenticate" | "step-up" | "add" | "recover";

export interface RecoveryCode {
  id: string;
  /** HMAC-SHA256(pepper, PBKDF2(code)), base64. The pepper is not stored here. */
  hash: string;
  /** base64 salt, at least 128 bits. */
  salt: string;
  iterations: number;
  kdf: "pbkdf2-sha256+hmac";
  usedAt: string | null;
}

export interface Credential {
  /** base64url credential id */
  id: string;
  /** base64url COSE public key */
  publicKey: string;
  counter: number;
  transports: string[];
  deviceType: DeviceType;
  backedUp: boolean;
  /** Authenticator Attestation GUID, or all zeros when the authenticator did not identify itself. */
  aaguid: string;
  nickname: string;
  createdAt: string;
  lastUsedAt: string | null;
  /** Set when a signature counter moves backwards. Further assertions from this credential are refused. */
  cloneSuspected: boolean;
}

export interface Notification {
  id: string;
  createdAt: string;
  message: string;
  read: boolean;
}

export interface User {
  id: string;
  username: string;
  displayName: string;
  /** base64url user handle. Random, not the username — WebAuthn user handles should not be PII. */
  userHandle: string;
  createdAt: string;
  credentials: Credential[];
  recoveryCodes: RecoveryCode[];
  notifications: Notification[];
  failedAttempts: number;
  lockedUntil: number | null;
}

export interface Challenge {
  challenge: string;
  purpose: ChallengePurpose;
  /**
   * When true, the assertion must belong to `userId`. A null userId with pinned set means the
   * username was not found; any real credential must be rejected so a discoverable passkey
   * cannot sign a different account in through the username form.
   */
  pinned: boolean;
  userId: string | null;
  username: string | null;
  displayName: string | null;
  userHandle: string | null;
  expiresAt: number;
}

export interface Session {
  id: string;
  userId: string;
  createdAt: number;
  lastSeen: number;
  absoluteExpiresAt: number;
  stepUpUntil: number | null;
  credentialId: string;
  deviceType: DeviceType;
  backedUp: boolean;
  userVerified: boolean;
}

/** A recovery code opens this grant. It is not a signed-in session. */
export interface RecoveryGrant {
  id: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
  /** Recovery code that was consumed to open the grant. */
  codeId: string;
}

export interface AuditEvent {
  id: string;
  at: string;
  userId: string | null;
  username: string | null;
  kind: string;
  detail: string;
}

export interface Database {
  users: User[];
  challenges: Challenge[];
  sessions: Session[];
  grants: RecoveryGrant[];
  events: AuditEvent[];
}
