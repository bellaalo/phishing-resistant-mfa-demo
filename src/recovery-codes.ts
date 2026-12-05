import { createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";
import { randomUUID } from "node:crypto";
import type { RecoveryCode } from "./types.js";

/**
 * Crockford-like alphabet without 0/1/l/o so a printed code survives a careful retype.
 * 16 symbols from 10 random bytes is 80 bits. SP 800-63B-4 §4.2.1.1 requires at least 64 bits.
 */
const ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";

export function generateRecoveryCodeSet(
  count: number,
  iterations: number,
  pepper: Buffer,
): { plaintext: string[]; records: RecoveryCode[] } {
  const plaintext: string[] = [];
  const records: RecoveryCode[] = [];
  for (let index = 0; index < count; index += 1) {
    const code = formatCode(randomBytes(10));
    plaintext.push(code);
    records.push(storeRecord(code, iterations, pepper));
  }
  return { plaintext, records };
}

export function replaceOneRecoveryCode(
  records: RecoveryCode[],
  usedId: string,
  iterations: number,
  pepper: Buffer,
  nowIso: string,
): { records: RecoveryCode[]; plaintext: string } {
  const code = formatCode(randomBytes(10));
  const next = records.map((record) =>
    record.id === usedId ? { ...record, usedAt: nowIso } : record,
  );
  next.push(storeRecord(code, iterations, pepper));
  return { records: next, plaintext: code };
}

export function verifyRecoveryCode(
  records: RecoveryCode[],
  presented: string,
  pepper: Buffer,
): RecoveryCode | undefined {
  const normalized = normalizeRecoveryCode(presented);
  const material = normalized.length === 16 ? normalized : "placeholder-code!!";
  let found: RecoveryCode | undefined;
  // Hash every stored code, including spent ones, so a match is not faster than a miss.
  for (const record of records) {
    const actual = hashRecoveryCode(material, Buffer.from(record.salt, "base64"), record.iterations, pepper);
    const expected = Buffer.from(record.hash, "base64");
    const matches = actual.length === expected.length && timingSafeEqual(actual, expected);
    if (matches && !record.usedAt && normalized.length === 16) found = record;
  }
  return found;
}

/** Spend the same work as a full-set miss so a missing username is not a fast reject. */
export function burnRecoveryComparison(pepper: Buffer, iterations: number, rounds: number): void {
  for (let index = 0; index < rounds; index += 1) {
    hashRecoveryCode(`missing-account-${index}`, Buffer.alloc(16, index + 1), iterations, pepper);
  }
}

export function normalizeRecoveryCode(input: string): string {
  return input.toLowerCase().replace(/[^a-z2-9]/g, "").replace(/[lo]/g, "");
}

function storeRecord(code: string, iterations: number, pepper: Buffer): RecoveryCode {
  const salt = randomBytes(16);
  return {
    id: randomUUID(),
    hash: hashRecoveryCode(normalizeRecoveryCode(code), salt, iterations, pepper).toString("base64"),
    salt: salt.toString("base64"),
    iterations,
    kdf: "pbkdf2-sha256+hmac",
    usedAt: null,
  };
}

/**
 * PBKDF2-HMAC-SHA256 is the scheme in SP 800-132, which SP 800-63B-4 §3.1.1.2 points at.
 * The HMAC step is the extra keyed hash that section says verifiers SHOULD apply, with the
 * key kept outside the user record.
 */
function hashRecoveryCode(normalized: string, salt: Buffer, iterations: number, pepper: Buffer): Buffer {
  const derived = pbkdf2Sync(normalized, salt, iterations, 32, "sha256");
  return createHmac("sha256", pepper).update(derived).digest();
}

function formatCode(bytes: Buffer): string {
  let value = 0;
  let bits = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < 16) {
      bits -= 5;
      out += ALPHABET[(value >> bits) & 31] ?? "";
    }
  }
  return `${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8, 12)}-${out.slice(12, 16)}`;
}
