# Ceremony sequences

These diagrams describe this reference relying party and the same outcomes on Amazon Cognito and Microsoft Entra ID. They are the protocol shapes, not a production integration.

Passkeys are FIDO2 credentials: the [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) API in the browser, and the [FIDO CTAP 2.3](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html) protocol between the client and the authenticator. This server only sees the WebAuthn JSON.

## Registration

The account does not exist until `verifyRegistrationResponse` succeeds. A failed or abandoned ceremony leaves no user row, and the challenge cannot be reused.

```mermaid
sequenceDiagram
  actor User
  participant Browser
  participant RP as Passkey Reference
  participant Auth as Authenticator

  User->>Browser: Username and display name
  Browser->>RP: POST /api/register/options
  Note over RP: Random challenge, 5 minute TTL<br/>residentKey required<br/>userVerification required<br/>attestation none<br/>user handle is 32 random bytes, not the username
  RP-->>Browser: PublicKeyCredentialCreationOptions
  Browser->>Auth: navigator.credentials.create
  Note over Auth: UV gesture (PIN or biometric)<br/>Key stays on the authenticator<br/>RP ID is mixed into authenticator data
  Auth-->>Browser: attestationObject, clientDataJSON
  Browser->>RP: POST /api/register/verify
  Note over RP: Origin, RP ID hash, UP, UV,<br/>challenge match, attestation fmt none
  RP-->>Browser: Session cookie, recovery codes once
```

## Authentication

Discoverable sign-in sends no allow-list, so the authenticator picks a passkey for this RP ID. Username-first sign-in (the Cognito shape) pins the ceremony to that account and sends `allowCredentials`.

```mermaid
sequenceDiagram
  actor User
  participant Browser
  participant RP as Passkey Reference
  participant Auth as Authenticator

  User->>Browser: Sign in
  Browser->>RP: POST /api/login/options
  Note over RP: New challenge<br/>userVerification required<br/>Allow-list only when a username was pinned
  RP-->>Browser: PublicKeyCredentialRequestOptions
  Browser->>Auth: navigator.credentials.get
  Note over Auth: Signs authenticatorData and the hash of clientDataJSON<br/>clientDataJSON carries the real origin and the challenge
  Auth-->>Browser: assertion
  Browser->>RP: POST /api/login/verify
  Note over RP: Signature, origin, RP ID, UV,<br/>user handle, single-use challenge,<br/>counter if it is not stuck at zero
  RP-->>Browser: httpOnly session cookie
```

## Binding another passkey

SP 800-63B-4 §4.1.2.1 says a new authenticator is bound only after authentication at the current AAL, and that subscribers should keep at least two. Removing the final passkey is refused so the account cannot be emptied by a single session.

```mermaid
sequenceDiagram
  actor User
  participant Browser
  participant RP as Passkey Reference
  participant Auth as New authenticator

  User->>Browser: Add a passkey (existing session)
  Browser->>RP: POST /api/authenticators/options
  Note over RP: Session required<br/>excludeCredentials lists current ids
  RP-->>Browser: creation options
  Browser->>Auth: navigator.credentials.create
  Auth-->>Browser: attestation
  Browser->>RP: POST /api/authenticators/verify
  Note over RP: Same checks as enrollment<br/>Audit event and in-app notice
  RP-->>Browser: Updated authenticator list
```

Destructive changes (remove a passkey, replace the recovery-code set) insert a fresh assertion first. That step-up marker lasts five minutes and is cleared when it is used.

## Recovery

A recovery code is a saved look-up secret (SP 800-63B-4 §4.2.1.1), not a passkey. Presenting it does not create a session. AAL2 recovery in §4.2.3.2 needs two different recovery methods, or one method plus a bound single-factor authenticator, or repeated identity proofing. This demo has only one method, so the grant is labeled re-enrollment, not an AAL2 sign-in.

```mermaid
sequenceDiagram
  actor User
  participant Browser
  participant RP as Passkey Reference

  User->>Browser: Username and one recovery code
  Browser->>RP: POST /api/recover/start
  Note over RP: PBKDF2 plus HMAC pepper<br/>Unknown user and bad code share one error<br/>Code is spent immediately<br/>One replacement code is issued<br/>Grant cookie, 10 minutes, no session
  RP-->>Browser: Replacement code, shown once
  Browser->>RP: POST /api/recover/options
  Note over RP: Grant cannot call /api/me or add a passkey any other way
  RP-->>Browser: creation options
  Browser->>RP: POST /api/recover/verify
  Note over RP: New passkey stored<br/>Grant deleted<br/>Only now is a session issued
  RP-->>Browser: Session and the replacement code again
```

## Amazon Cognito passkeys

Cognito will not register a passkey until some other factor has already signed the user in. The choice-based `USER_AUTH` flow is the only passkey sign-in. See [idp-patterns.md](idp-patterns.md).

```mermaid
sequenceDiagram
  actor User
  participant App
  participant Cognito as Cognito user pool
  participant Browser

  Note over Cognito: Essentials or Plus<br/>ALLOW_USER_AUTH<br/>WEB_AUTHN plus another first factor
  User->>App: Sign in with password or OTP
  App->>Cognito: USER_AUTH
  Cognito-->>App: Tokens
  App->>Browser: Open managed login /passkeys/add
  Browser->>Cognito: WebAuthn create
  Cognito-->>Browser: Passkey stored, up to 20
  User->>App: Later sign-in, username then passkey
  App->>Cognito: InitiateAuth USER_AUTH, PREFERRED_CHALLENGE WEB_AUTHN
  Cognito-->>App: WEB_AUTHN challenge
  App->>Browser: navigator.credentials.get
  Browser-->>App: AuthenticationResponseJSON
  App->>Cognito: RespondToAuthChallenge CREDENTIAL
  Cognito-->>App: ID, access, and refresh tokens
```

## Microsoft Entra authentication strength

An authentication strength does not replace the first prompt by itself. Conditional Access evaluates it when a token for the protected resource is issued. The user can still begin with a password and must then satisfy the strength. Pair the strength with the passkey authentication method, and register a phishing-resistant method before enforcement. Temporary Access Pass is a bootstrap tool. It is not in the built-in phishing-resistant strength.

```mermaid
sequenceDiagram
  actor User
  participant Browser
  participant Entra as Microsoft Entra ID
  participant App as Protected application

  User->>Browser: Open the application
  Browser->>Entra: Sign-in
  Note over Entra: User proves a registered method
  Entra->>Entra: Conditional Access requires Phishing-resistant MFA
  alt Method already satisfies the strength
    Entra-->>Browser: Token
  else Password or phishable MFA only
    Entra-->>Browser: Ask for WHfB, a passkey, or multifactor certificate-based auth
    Browser->>Entra: FIDO2 assertion or equivalent
    Entra-->>Browser: Token
  end
  Browser->>App: Access token
  Note over App: Application-layer sign-in, not a VPN
```
