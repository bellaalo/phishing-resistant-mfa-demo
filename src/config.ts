export interface AppConfig {
  rpName: string;
  rpId: string;
  origin: string;
  challengeTtlMs: number;
  sessionAbsoluteMs: number;
  sessionIdleMs: number;
  stepUpTtlMs: number;
  recoveryGrantTtlMs: number;
  /** Consecutive failed ceremonies before the account is locked. NIST SP 800-63B-4 §3.2.2 caps this at 100; a lower limit is allowed. */
  maxFailedAttempts: number;
  lockoutMs: number;
  /**
   * When true, registration and sign-in refuse credentials whose Backup Eligibility flag is set.
   * That flag is a signal, not proof of hardware isolation or FIPS 140. Syncable authenticators
   * are prohibited at AAL3 (SP 800-63B-4 §2.3.2) and may be used at AAL2 under Appendix B.
   */
  rejectBackupEligible: boolean;
  pbkdf2Iterations: number;
  maxCredentials: number;
  recoveryCodeCount: number;
}

export function configFromEnv(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const origin = env.ORIGIN ?? "http://localhost:3000";
  const idleMinutes = numberEnv(env.SESSION_IDLE_MINUTES, 60);
  const absoluteHours = numberEnv(env.SESSION_ABSOLUTE_HOURS, 12);
  return {
    rpName: env.RP_NAME ?? "Passkey Reference",
    rpId: env.RP_ID ?? "localhost",
    origin,
    challengeTtlMs: 5 * 60 * 1000,
    sessionAbsoluteMs: absoluteHours * 60 * 60 * 1000,
    sessionIdleMs: idleMinutes * 60 * 1000,
    stepUpTtlMs: 5 * 60 * 1000,
    recoveryGrantTtlMs: 10 * 60 * 1000,
    maxFailedAttempts: numberEnv(env.MAX_FAILED_ATTEMPTS, 8),
    lockoutMs: numberEnv(env.LOCKOUT_MINUTES, 15) * 60 * 1000,
    rejectBackupEligible: env.REJECT_BACKUP_ELIGIBLE === "true",
    pbkdf2Iterations: numberEnv(env.PBKDF2_ITERATIONS, 210_000),
    maxCredentials: 10,
    recoveryCodeCount: 8,
  };
}

function numberEnv(value: string | undefined, fallback: number): number {
  if (value === undefined || value === "") return fallback;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return parsed;
}
