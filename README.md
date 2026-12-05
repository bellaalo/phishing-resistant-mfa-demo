# Passkey Reference

A local relying party for **phishing-resistant MFA with FIDO2 passkeys**. It registers a passkey, signs in with it, lets an account hold several authenticators, and recovers by spending a one-time code to bind a new passkey.

**This is a reference demo, not a production identity provider.** Do not put real accounts on it. Do not expose it to the internet. It is here so an IAM engineer can read a complete WebAuthn verifier, run the ceremony, and point at the same outcome on Cognito, Okta, and Entra.

The standards notes were checked in December 2026 against [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) (W3C Recommendation, 25 August 2026), [CTAP 2.3](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html) (FIDO Proposed Standard, 26 February 2026), [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) (July 2025), and [OMB M-22-09](https://www.whitehouse.gov/wp-content/uploads/2022/01/m-22-09.pdf) (26 January 2022). Gaps are written down in [docs/standards.md](docs/standards.md). This project does not claim AAL certification, FIPS 140 validation, or FIDO certification.

## What you can do with it

- Create an account by registering a passkey. There is no password on that path.
- Sign in with a discoverable passkey, or username-first, which is the shape Amazon Cognito uses.
- Add another passkey, rename one, and remove one. The last passkey cannot be removed.
- Spend a recovery code. That does not sign you in. It opens a ten-minute grant whose only job is to register a replacement passkey.
- Read the assurance line on the account page: UV was required, and the passkey reported either a device-bound signal or backup eligibility. That line refuses to call the session AAL3.

A phisher at a different domain cannot exercise the passkey. The browser puts the real origin in `clientDataJSON`, the authenticator hashes the RP ID into the signed authenticator data, and the server checks both, plus a single-use challenge and the UV flag. NIST calls this verifier name binding (SP 800-63B-4 §3.2.5). It is not channel binding. A certificate wrongly issued for this exact domain is outside what WebAuthn stops.

```mermaid
sequenceDiagram
  actor User
  participant Browser
  participant RP as Passkey Reference
  participant Auth as Authenticator
  User->>Browser: Sign in
  Browser->>RP: POST /api/login/options
  RP-->>Browser: Challenge, UV required
  Browser->>Auth: navigator.credentials.get
  Auth-->>Browser: Signs authenticatorData and the clientData hash
  Browser->>RP: POST /api/login/verify
  Note over RP: Origin, RP ID, UV, challenge, counter
  RP-->>Browser: httpOnly session
```

The rest of the diagrams, including Cognito and Entra, are in [docs/sequences.md](docs/sequences.md).

## Run it

Node.js 20 or newer. The browser needs a platform authenticator or a security key. `localhost` is a secure context, so WebAuthn works without HTTPS. The RP ID has to be the host you type in the address bar. An IP address will not work as an RP ID.

### Docker

```bash
docker compose up --build
```

Open http://localhost:3000. Accounts persist in the `passkey-data` volume. The container listens as a non-root user.

`ORIGIN` and `RP_ID` are `localhost` in the compose file. If you open the site as `127.0.0.1`, registration fails the RP ID check. Use `localhost`.

### Without Docker

```bash
npm ci
npm run dev
```

`npm start` serves a production build (`npm run build` first). Dev mode reloads the server and rebuilds the browser bundle.

Set `DATA_PATH` to a JSON file if you want accounts to survive a restart. Unset, `npm start` uses `data/store.json`. An empty `DATA_PATH` keeps everything in memory.

| Variable | Default | What it does |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port |
| `ORIGIN` | `http://localhost:3000` | Expected WebAuthn origin. Must match the browser, no trailing slash. |
| `RP_ID` | `localhost` | Relying party ID. A registrable domain, or `localhost`. Not an IP. |
| `RP_NAME` | `Passkey Reference` | Name shown in the authenticator prompt |
| `DATA_PATH` | `data/store.json` | User store. The pepper is a sibling file, not a field on the user. |
| `REJECT_BACKUP_ELIGIBLE` | `false` | Refuse passkeys whose Backup Eligibility flag is set. A signal, not an AAL3 proof. |
| `SESSION_ABSOLUTE_HOURS` | `12` | Absolute session lifetime. Inside the AAL2 guidance, and equal to the AAL3 maximum. |
| `SESSION_IDLE_MINUTES` | `60` | Idle timeout. The AAL2 figure, not AAL3’s 15 minutes. |
| `PBKDF2_ITERATIONS` | `210000` | Cost factor for recovery-code hashes (SP 800-132). |
| `MAX_FAILED_ATTEMPTS` | `8` | Failures before a 15-minute lock. NIST’s cap is 100. A lower number is allowed. |

## What the verifier actually checks

| Property | How | Why |
| --- | --- | --- |
| Discoverable credential | `residentKey: "required"` | A passkey the authenticator can offer without the server listing credential ids |
| User verification | `userVerification: "required"`, and the UV flag must be set | Treats the passkey as multi-factor: a key you have, unlocked by a PIN or biometric that never leaves the device |
| Verifier name binding | RP ID hashed into authenticator data, origin checked against `ORIGIN` | Phishing resistance per SP 800-63B-4 §3.2.5 |
| Replay resistance | Random challenge, five minutes, single use | SP 800-63B-4 §3.2.7 |
| Clone hint | Signature counter must move forward when it is not stuck at zero | A backwards counter blocks that credential. A constant zero, common on platform passkeys, does not. |
| Several authenticators | Add and remove, last one kept | SP 800-63B-4 §4.1.2 |
| Recovery codes | 80 bits, PBKDF2-HMAC-SHA256, 128-bit salt, HMAC pepper, single use | Saved recovery codes, §4.2.1.1. One method is not AAL2 recovery (§4.2.3.2). |
| Step-up | A fresh assertion before removal or code replacement | Authentication intent for a destructive change |
| Session | Server-side, `HttpOnly`, `SameSite=Lax`, idle and absolute timeouts | §5. `Secure` when the origin is HTTPS. |
| User handle | 32 random bytes | Not the username. The handle should not be personal data. |
| Attestation | `none` | The public-facing choice in §3.2.4 and Appendix B. Federal enterprise verifiers should use attestation. This demo does not check FIDO MDS. |

Writes from the browser must send `Origin` equal to `ORIGIN` and the header `X-Passkey-Reference: 1`. There is no cross-origin API.

## What this demo does not do

- It is not FIPS 140 validated, and it does not prove a key is non-exportable. Do not call a session AAL3.
- It does not identity-proof anyone. Usernames are whatever the browser typed.
- Recovery is one saved code. SP 800-63B-4 §4.2.3.2 wants two different methods, or one method plus a remaining factor, or repeat proofing. The UI says this in the recovery screen.
- Notices are in-app. Section 4.6 wants a channel that is not the session that made the change, and two addresses on the account.
- The pepper sits in a file next to the JSON store, not in an HSM.
- Rate limits and the replacement-code plaintext live in one process. Restarting drops an unshown replacement code. The spent code stays spent. The other codes still work.
- There is no federation, no device-posture signal, and no admin console. An unauthenticated admin console would be a bad example.

## Map

| Path | What it is |
| --- | --- |
| `src/ceremonies.ts` | Registration, sign-in, step-up, extra passkeys, recovery |
| `src/app.ts` | HTTP, cookies, CSRF origin check, rate limit |
| `src/recovery-codes.ts` | Code generation and PBKDF2 verification |
| `tests/` | A small ES256 authenticator plus the ceremony tests |
| `e2e/` | Chromium virtual authenticator through the real page |
| [docs/standards.md](docs/standards.md) | WebAuthn, CTAP, SP 800-63B-4, M-22-09, and the gaps |
| [docs/idp-patterns.md](docs/idp-patterns.md) | Cognito Essentials, Okta authentication policies, Entra authentication strengths |
| [docs/rollout-playbook.md](docs/rollout-playbook.md) | Phases, comms, help desk, fallback, metrics |
| [docs/sequences.md](docs/sequences.md) | Mermaid sequences for the ceremonies and the IdPs |

## Tests

```bash
npm test          # verifier ceremonies, no browser
npm run typecheck
npm run test:e2e  # Playwright, Chromium virtual authenticator
```

CI runs all three, plus `docker build`. The unit tests cover UV, origin, RP ID, challenge replay, a backwards signature counter, a counter that stays at zero, rejection of backup-eligible passkeys when that policy is on, account lockout, idle timeout, and recovery that does not mint a session until a new passkey exists.

## License

[MIT](LICENSE).
