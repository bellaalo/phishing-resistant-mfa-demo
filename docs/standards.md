# Standards this reference is checked against

Checked in December 2026 against the published texts below. Paraphrases are labeled as such. Where a control is only partly demonstrated, the gap is stated next to it. This server does not claim conformance, AAL certification, or FIDO certification.

| Document | What it is here | URL |
| --- | --- | --- |
| W3C WebAuthn Level 3, Recommendation, 25 August 2026 | The browser API and the relying-party checks | https://www.w3.org/TR/webauthn-3/ |
| FIDO CTAP 2.3, Proposed Standard, 26 February 2026 | How the browser talks to a roaming authenticator. This server does not speak CTAP. | https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html |
| FIDO Alliance passkeys overview | The product word “passkey”: a discoverable FIDO credential, synced or device-bound | https://fidoalliance.org/passkeys/ |
| NIST SP 800-63B-4, July 2025 | Authenticator assurance, phishing resistance, recovery, sessions. Supersedes SP 800-63B (2 March 2020). | https://pages.nist.gov/800-63-4/sp800-63b.html and https://csrc.nist.gov/pubs/sp/800/63/b/4/final |
| NIST SP 800-63B-4 Appendix B | Normative rules for syncable authenticators | https://pages.nist.gov/800-63-4/sp800-63b/syncable/ |
| OMB memorandum M-22-09, 26 January 2022 | Federal zero-trust actions, including phishing-resistant MFA | https://www.whitehouse.gov/wp-content/uploads/2022/01/m-22-09.pdf |

WebAuthn Level 2 (8 April 2021) remains the specification many deployed browsers implemented first. Level 3 is the stable successor. The ceremonies in this repo use Level 3 registration and assertion JSON via `@simplewebauthn/server` 14 and `@simplewebauthn/browser` 14.

## What “phishing-resistant” means in these two documents

OMB M-22-09 footnote 6 says phishing-resistant authentication is designed to detect and prevent disclosure of authentication secrets and authenticator outputs to a website or application masquerading as a legitimate system.

SP 800-63B-4 §3.2.5 uses the same idea and retires the older name “verifier impersonation.” Phishing resistance has to work without relying on the claimant to notice the fake site. Manual entry of an OTP, an out-of-band code, or a push approval is not phishing-resistant, because an impostor verifier can relay that output. Passwords are not phishing-resistant.

Section 3.2.5 recognizes two methods. Both qualify. Channel binding is the stronger of the two because a mis-issued verifier certificate does not let an attacker relay the authentication onto a different channel. Client-authenticated TLS, as used by PIV and CAC, is the example. Verifier name binding is the other method. WebAuthn, used by FIDO2 authenticators, is the example: the authenticator chooses a key for the authenticated domain of the verifier. A fake site at a different domain gets a different key, or no key, and cannot replay a signature made for the real RP ID.

This demo implements verifier name binding only. It does not implement channel binding.

## Authenticator assurance

The non-normative summary in SP 800-63B-4 Table 1:

| | AAL1 | AAL2 | AAL3 |
| --- | --- | --- | --- |
| Phishing resistance | Not required | Recommended, and a phishing-resistant option must be offered | Required |
| Replay resistance | Not required | Required | Required |
| Authentication intent | Not required | Recommended | Required |
| Key export | Permitted | Permitted | Prohibited |

Normative text that this demo is aligned to, and where it stops:

**AAL2 §2.2.2.** Verifiers shall offer at least one phishing-resistant option. Federal agencies shall require staff, contractors, and partners to use phishing-resistant authentication to access federal information systems. Verifiers should encourage it generally, because phishing is a common path. At least one authenticator at AAL2 shall be replay-resistant. Authentication intent should be demonstrated. Federal cryptographic authenticators are to be FIPS 140 Level 1. This demo offers the phishing-resistant option and requires it for every session. It is not a FIPS 140 module.

**AAL2 reauthentication §2.2.3.** The overall session lifetime should be no more than 24 hours. Inactivity should be no more than 1 hour. Defaults here are 12 hours absolute and 60 minutes idle. Twelve hours is inside the AAL2 guidance and is also the AAL3 maximum. Sixty minutes matches the AAL2 inactivity guidance, not the tighter AAL3 figure.

**AAL3 §2.3.** AAL3 requires a cryptographic authenticator with a non-exportable private key, phishing resistance, replay resistance, and authentication intent on every reauthentication. Overall lifetime shall be no more than 12 hours. Inactivity should be no more than 15 minutes. Reauthentication is full AAL3 authentication, not a shorter step. Syncable authenticators shall not be used at AAL3, because syncing requires an exportable private key. Hardware isolation and FIPS 140 Level 1 apply.

This demo does **not** claim AAL3. The Backup Eligibility flag is only a signal from the authenticator. `REJECT_BACKUP_ELIGIBLE=true` refuses credentials that set that flag. That is a policy example, not evidence of non-exportability, hardware isolation, or FIPS 140. Operators who want the AAL3 session shape can also set `SESSION_IDLE_MINUTES=15`. The idle default stays at 60 minutes because the target of the demo is the AAL2 phishing-resistant option.

## Syncable passkeys (Appendix B, normative)

Appendix B allows syncable authenticators at AAL2 when its extra rules are met, and forbids them at AAL3. Federal enterprise use adds FISMA-moderate sync fabrics, device management, agency-managed sync accounts, and a preference for attestation. Public-facing applications should not refuse syncable passkeys merely because attestation is missing. Doing so pushes people back to phishing-prone methods such as PSTN one-time codes.

WebAuthn flags Appendix B tells agencies to read:

| Flag | Requirement in Appendix B | What this server does |
| --- | --- | --- |
| User present (UP) | Verifiers should confirm it. It supports authentication intent (§3.2.8). | Required on registration and on assertion. |
| User verified (UV) | Verifiers shall ask that UV be preferred and shall read the flag. If UV is unset, treat the authenticator as single-factor. | This server sends `userVerification: "required"` and rejects a response whose UV flag is unset, so the passkey is treated as a multi-factor cryptographic authenticator (possession plus a local activation factor). |
| Backup Eligibility (BE) | Verifiers may use it to restrict syncable authenticators. It is how a device-bound credential is distinguished from one that can be copied. | Stored and shown. Refused only when `REJECT_BACKUP_ELIGIBLE=true`. |
| Backup State (BS) | Verifiers may read it. Agencies should not use it to accept or reject public users, because of the user-experience cost. | Stored and shown. Not used as an accept/reject rule. |

A signature counter that moves backwards, when either the stored or the new value is greater than zero, is treated as a possible clone. The credential is blocked. Many platform passkeys always report zero. Appendix B and the WebAuthn spec both allow that, and a stuck zero cannot prove cloning. The tests cover both cases.

Attestation format in this demo is `none`. Section 3.2.4 says federal enterprise verifiers should use attestation to learn the authenticator’s source and capabilities. The same section, and Appendix B, say missing attestation should not block syncable authenticators for broad public applications. `none` matches the public-facing choice. There is no FIDO Metadata Service check here. An enterprise deployment that needs manufacturer attestation would switch to `direct` or `enterprise` and verify against MDS. Cognito, as of the docs cited in [idp-patterns.md](idp-patterns.md), also does not enforce attestation.

## Replay resistance and intent

Section 3.2.7: a protocol resists replay when a recorded message will not authenticate later. Challenges and nonces do this. Passwords do not. Every ceremony here uses a random challenge, stored server-side, accepted once, and expired after five minutes. The WebAuthn signature covers `authenticatorData` concatenated with SHA-256 of `clientDataJSON`, and `clientDataJSON` contains that challenge and the origin.

Section 3.2.8: authentication intent means the claimant does something explicit for that authentication. A passkey ceremony does this with the UV gesture. The reference does not treat “the session cookie is still in the browser” as intent for removing a passkey or replacing recovery codes. Those actions need a new assertion.

## Binding, recovery, and notification

Section 4.1.2: CSPs shall allow more than one authenticator on an account. They should encourage at least two, so recovery is rare. Binding another authenticator requires authentication at the lower of the account’s current maximum AAL and the AAL the new authenticator will be used at. This demo’s session was opened with a UV passkey, and that session is what authorizes adding another passkey. The new binding is written to the audit log. The in-app notice is a stand-in, not the independent notification §4.6 requires.

Section 4.2.1.1, saved recovery codes:

- At least 64 bits from an approved random bit generator. These codes are 80 bits (16 characters from a 32-character alphabet).
- Stored hashed with a password hashing scheme as in §3.1.1.2, because they are under the 112-bit floor in SP 800-131A. The scheme here is PBKDF2-HMAC-SHA256 (SP 800-132, which §3.1.1.2 points at), a 128-bit salt, the iteration count stored on the record, and an HMAC pepper kept beside the database rather than inside the user record. The pepper is not in an HSM. That is the §3.1.1.2 “should,” not met in full.
- Throttled (§3.2.2). The normative cap is 100 consecutive failures. Agencies may set a lower cap. The default here is 8, then a 15-minute lock. Every stored code is hashed before the verifier answers, and an unknown username does the same number of hashes as a full set, so “no such account” is not a cheaper reply than a wrong code. That is still not a perfect constant-time compare across accounts whose code counts have drifted.
- Account enumeration. Login options for an unknown username still return a ceremony-shaped challenge, so that call does not say whether the account exists. A locked account returns HTTP 423 with a lockout message. That reply does reveal that the username is registered. The tradeoff is accepted here so a locked user is not left guessing why sign-in failed.
- Single use. A used code is invalidated, and a new code is issued. Replacing the whole set also invalidates the previous set. Both events are audited. §4.2.1.1 says issuing a replacement shall cause a §4.6 notification. The in-app note does not satisfy that by itself.

Section 4.2.3.2, recovery at AAL2, shall be one of:

1. Two recovery codes obtained by different methods (saved, issued, recovery contact), or
2. One recovery code plus a single-factor authenticator still bound to the account, or
3. Repeated identity proofing, if the account was proofed.

This reference has no identity proofing, no issued-code channel, and no recovery contact. Recovery is one saved code followed by binding a new passkey. That is intentionally weaker than §4.2.3.2. The UI says so. Do not describe a completed recovery as an AAL2 authentication. After the new passkey verifies, the session is an ordinary passkey session.

Section 4.6: binding and recovery notifications go to an address that is not the channel performing the change, and a CSP supports at least two notification addresses. This demo has nowhere to send that message. The audit log is the lab record.

Section 3.2.2 also says the verifier should reset the failure count after a successful authentication at that AAL. A successful passkey sign-in clears the counter. WebAuthn assertions are not online-guessable the way passwords are. Failures still increment the same counter, and sign-in attempts are rate-limited per client address. The rate limit lives in memory in one process. It is not a distributed control.

## Sessions

Section 5 allows a session after authentication, bounded by inactivity and an overall timeout, or ended by logout. The cookie is an identifier for a server-side session, not a bearer token stuffed with claims. It is `HttpOnly` and `SameSite=Lax`. `Secure` is set when `ORIGIN` is `https`. Logout deletes the server record. Idle timeout and absolute timeout are both enforced. A recovery grant is a different cookie and cannot open `/api/me`.

## OMB M-22-09, and how the demo maps

The identity actions in the memorandum:

1. Centralized identity management that applications can integrate with. This repo is the relying party, not that enterprise directory. [idp-patterns.md](idp-patterns.md) shows the same ceremonies on Cognito, Okta, and Entra, which is where a workforce deployment would actually live. M-22-09 also says MFA belongs at the application, not at the network. A VPN login is not a substitute.
2. Strong MFA for the enterprise. For agency staff, contractors, and partners, phishing-resistant MFA is required. For the public, it must be offered, not forced on every user. Routine self-service access for the workforce drops methods that fail to resist phishing, including SMS, voice, one-time codes, and push. PIV and WebAuthn are the two examples the memorandum names. Password rules must not demand special characters or periodic rotation (SP 800-63B-4 §3.1.1 says the same for composition and rotation).
3. At least one device signal alongside the authenticated identity when authorizing access. This demo does not read a device-posture signal. The playbook lists it as adjacent work.

The memorandum’s FY 2024 milestones are the original schedule, not a statement that every agency has finished. The phishing-resistant requirement is the standing control.

## Privacy of the user handle

WebAuthn’s user handle is an RP-chosen identifier, up to 64 bytes, returned by the authenticator on assertion. This server uses 32 random bytes. The username is the account’s `name` shown to the user, not the handle. Putting an email address in the handle would hand that identifier to every authenticator that stores the credential.

## What a production verifier would still add

- FIPS 140 validation for federal verifiers and authenticators.
- An attested, device-bound authenticator path where AAL3 is actually required, plus the Appendix B enterprise controls where synced passkeys are allowed at AAL2.
- Independent notification addresses, and a second recovery method or proofing, before calling recovery AAL2.
- A pepper in an HSM or equivalent, separate from the database host.
- Durable storage, redundant rate limits, and revocation that reaches every node.
- Federation (SP 800-63C-4) if this relying party should consume an agency IdP instead of being one.
