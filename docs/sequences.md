# Ceremony sequences

These diagrams describe this reference relying party and the same outcomes on Amazon Cognito and Microsoft Entra ID. They are the protocol shapes, not a production integration. Each figure is a rendered PNG. The editable draw.io source sits next to it under [diagrams/](diagrams/).

Passkeys are FIDO2 credentials: the [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) API in the browser, and the [FIDO CTAP 2.3](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html) protocol between the client and the authenticator. This server only sees the WebAuthn JSON.

## Registration

The account does not exist until `verifyRegistrationResponse` succeeds. A failed or abandoned ceremony leaves no user row, and the challenge cannot be reused.

![Passkey registration ceremony](diagrams/registration.png)

Editable source: [diagrams/registration.drawio](diagrams/registration.drawio)

## Authentication

Discoverable sign-in sends no allow-list, so the authenticator picks a passkey for this RP ID. Username-first sign-in (the Cognito shape) pins the ceremony to that account and sends `allowCredentials`.

![Passkey authentication ceremony](diagrams/authentication.png)

Editable source: [diagrams/authentication.drawio](diagrams/authentication.drawio)

## Binding another passkey

SP 800-63B-4 §4.1.2.1 says a new authenticator is bound only after authentication at the current AAL, and that subscribers should keep at least two. Removing the final passkey is refused so the account cannot be emptied by a single session.

![Binding another passkey](diagrams/bind-passkey.png)

Editable source: [diagrams/bind-passkey.drawio](diagrams/bind-passkey.drawio)

Destructive changes (remove a passkey, replace the recovery-code set) insert a fresh assertion first. That step-up marker lasts five minutes and is cleared when it is used.

## Recovery

A recovery code is a saved look-up secret (SP 800-63B-4 §4.2.1.1), not a passkey. Presenting it does not create a session. AAL2 recovery in §4.2.3.2 needs two different recovery methods, or one method plus a bound single-factor authenticator, or repeated identity proofing. This demo has only one method, so the grant is labeled re-enrollment, not an AAL2 sign-in.

The replacement code is shown after `/api/recover/start`. The session is issued only after the replacement passkey verifies. The verify response can include the replacement code again if the process still holds it; a restart drops that plaintext, and the spent code stays spent.

![Recovery by binding a new passkey](diagrams/recovery.png)

Editable source: [diagrams/recovery.drawio](diagrams/recovery.drawio)

## Amazon Cognito passkeys

Cognito will not register a passkey until some other factor has already signed the user in. The choice-based `USER_AUTH` flow is the only passkey sign-in. See [idp-patterns.md](idp-patterns.md).

![Amazon Cognito passkey registration and sign-in](diagrams/cognito-passkeys.png)

Editable source: [diagrams/cognito-passkeys.drawio](diagrams/cognito-passkeys.drawio)

## Microsoft Entra authentication strength

An authentication strength does not replace the first prompt by itself. Conditional Access evaluates it when a token for the protected resource is issued. The user can still begin with a password and must then satisfy the strength. Pair the strength with the passkey authentication method, and register a phishing-resistant method before enforcement. Temporary Access Pass is a bootstrap tool. It is not in the built-in phishing-resistant strength.

![Microsoft Entra authentication strength evaluation](diagrams/entra-auth-strength.png)

Editable source: [diagrams/entra-auth-strength.drawio](diagrams/entra-auth-strength.drawio)
