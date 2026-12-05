import { randomBytes, webcrypto } from "node:crypto";
import { isoBase64URL, isoCBOR } from "@simplewebauthn/server/helpers";
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";

const subtle = webcrypto.subtle;

export interface VirtualAuthenticatorOptions {
  rpId: string;
  origin: string;
  /** When set, the Backup Eligibility flag is set and the credential is reported as syncable. */
  backupEligible?: boolean;
  backedUp?: boolean;
  userVerified?: boolean;
  /** Signature counter stored at registration. Authentication increments it unless a count is passed in. */
  signCountStart?: number;
  aaguid?: Uint8Array;
}

/**
 * Enough of a CTAP authenticator to exercise @simplewebauthn/server.
 * Registration uses attestation format "none". Assertions are ES256 over
 * authenticatorData || SHA-256(clientDataJSON), which is what WebAuthn verifies.
 */
export class VirtualAuthenticator {
  readonly credentialId: Uint8Array;
  signCount: number;
  private readonly keyPair: CryptoKeyPair;
  private readonly rpId: string;
  private readonly origin: string;
  private readonly aaguid: Uint8Array;
  private readonly backupEligible: boolean;
  private readonly backedUp: boolean;
  private readonly userVerified: boolean;

  private constructor(options: VirtualAuthenticatorOptions, keyPair: CryptoKeyPair, credentialId: Uint8Array) {
    this.keyPair = keyPair;
    this.credentialId = credentialId;
    this.signCount = options.signCountStart ?? 0;
    this.rpId = options.rpId;
    this.origin = options.origin;
    this.aaguid = options.aaguid ?? new Uint8Array(16);
    this.backupEligible = options.backupEligible ?? false;
    this.backedUp = (options.backedUp ?? false) && (options.backupEligible ?? false);
    this.userVerified = options.userVerified ?? true;
  }

  static async create(options: VirtualAuthenticatorOptions): Promise<VirtualAuthenticator> {
    const keyPair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    return new VirtualAuthenticator(options, keyPair, Uint8Array.from(randomBytes(16)));
  }

  async register(input: {
    challenge: string;
    origin?: string;
    rpId?: string;
    userVerified?: boolean;
  }): Promise<RegistrationResponseJSON> {
    const coseKey = await this.cosePublicKey();
    const authData = await this.authenticatorData({
      rpId: input.rpId ?? this.rpId,
      signCount: this.signCount,
      userVerified: input.userVerified ?? this.userVerified,
      includeCredential: true,
      coseKey,
    });
    const clientData = clientDataJSON("webauthn.create", input.challenge, input.origin ?? this.origin);
    const attestationMap = new Map<string, unknown>([
      ["fmt", "none"],
      ["attStmt", new Map()],
      ["authData", authData],
    ]);
    const attestationObject = isoCBOR.encode(attestationMap as never);
    const id = isoBase64URL.fromBuffer(asBytes(this.credentialId));
    return {
      id,
      rawId: id,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: {
        clientDataJSON: isoBase64URL.fromBuffer(asBytes(clientData)),
        attestationObject: isoBase64URL.fromBuffer(asBytes(attestationObject)),
        transports: ["internal"],
      },
    };
  }

  async authenticate(input: {
    challenge: string;
    userHandle: string;
    origin?: string;
    rpId?: string;
    userVerified?: boolean;
    /** Force a counter. Used to simulate a cloned authenticator. Omit to increment. */
    signCount?: number;
  }): Promise<AuthenticationResponseJSON> {
    this.signCount = input.signCount ?? this.signCount + 1;
    const authData = await this.authenticatorData({
      rpId: input.rpId ?? this.rpId,
      signCount: this.signCount,
      userVerified: input.userVerified ?? this.userVerified,
      includeCredential: false,
    });
    const clientData = clientDataJSON("webauthn.get", input.challenge, input.origin ?? this.origin);
    const clientDataHash = new Uint8Array(await subtle.digest("SHA-256", clientData as BufferSource));
    const signed = concat([authData, clientDataHash]);
    const rawSignature = new Uint8Array(
      await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keyPair.privateKey, signed as BufferSource),
    );
    // WebAuthn wraps ES256 signatures in ASN.1 DER. WebCrypto returns raw r||s.
    const signature = derEcdsaSignature(rawSignature);
    const id = isoBase64URL.fromBuffer(asBytes(this.credentialId));
    return {
      id,
      rawId: id,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: {
        clientDataJSON: isoBase64URL.fromBuffer(asBytes(clientData)),
        authenticatorData: isoBase64URL.fromBuffer(asBytes(authData)),
        signature: isoBase64URL.fromBuffer(asBytes(signature)),
        userHandle: input.userHandle,
      },
    };
  }

  private async cosePublicKey(): Promise<Uint8Array> {
    const jwk = await subtle.exportKey("jwk", this.keyPair.publicKey);
    if (!jwk.x || !jwk.y) throw new Error("public key is missing coordinates");
    const cose = new Map<number, number | Uint8Array>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, isoBase64URL.toBuffer(jwk.x)],
      [-3, isoBase64URL.toBuffer(jwk.y)],
    ]);
    return asBytes(isoCBOR.encode(cose as never));
  }

  private async authenticatorData(input: {
    rpId: string;
    signCount: number;
    userVerified: boolean;
    includeCredential: boolean;
    coseKey?: Uint8Array;
  }): Promise<Uint8Array> {
    const rpIdHash = new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(input.rpId)));
    let flags = 0x01;
    if (input.userVerified) flags |= 0x04;
    if (this.backupEligible) flags |= 0x08;
    if (this.backedUp) flags |= 0x10;
    const parts = [rpIdHash, Uint8Array.of(flags), uint32be(input.signCount)];
    if (input.includeCredential && input.coseKey) {
      flags |= 0x40;
      parts[1] = Uint8Array.of(flags);
      parts.push(this.aaguid, uint16be(this.credentialId.length), this.credentialId, input.coseKey);
    }
    return concat(parts);
  }
}

/** SEQUENCE { INTEGER r, INTEGER s } as used by WebAuthn ES256 assertions. */
function derEcdsaSignature(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) throw new Error(`expected a 64-byte P-256 signature, got ${raw.length}`);
  const body = concat([derInteger(raw.slice(0, 32)), derInteger(raw.slice(32))]);
  if (body.length >= 128) throw new Error("DER signature length exceeded the short form");
  return concat([Uint8Array.of(0x30, body.length), body]);
}

function derInteger(component: Uint8Array): Uint8Array {
  let start = 0;
  while (start < component.length - 1 && component[start] === 0) start += 1;
  const trimmed = component.slice(start);
  const first = trimmed[0] ?? 0;
  const content = (first & 0x80) === 0 ? trimmed : concat([Uint8Array.of(0), trimmed]);
  return concat([Uint8Array.of(0x02, content.length), content]);
}

function asBytes(value: Uint8Array): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(value) as Uint8Array<ArrayBuffer>;
}

function clientDataJSON(type: "webauthn.create" | "webauthn.get", challenge: string, origin: string): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function uint32be(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

function uint16be(value: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value);
  return out;
}
