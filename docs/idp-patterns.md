# The same outcome on Cognito, Okta, and Entra

This reference relying party registers a passkey, signs in with it, allows more than one, and recovers by binding a new one. A workforce deployment usually does not run its own WebAuthn verifier. It turns the same outcome on in the enterprise IdP and enforces it in front of applications.

The vendor behavior below was checked against the vendor docs in December 2026. Consoles move. Confirm the control in a tenant before you write a standard around it.

| Outcome | This reference | Amazon Cognito | Okta (Identity Engine) | Microsoft Entra ID |
| --- | --- | --- | --- | --- |
| Phishing resistance | Verifier name binding, UV required | Passkey in the `USER_AUTH` flow. UV is preferred unless you set it to required. | Passkey (FIDO2 WebAuthn), and Okta FastPass where the platform caveats hold | Built-in authentication strength “Phishing-resistant MFA” |
| Who can use it | Anyone who can open this origin | Essentials or Plus. Not the Lite plan. | Identity Engine orgs with the passkey authenticator enabled | Every Entra ID edition, including Free. No extra passkey license. |
| More than one passkey | Yes, up to 10. The last one cannot be removed. | Up to 20 per user | Users can enroll multiple WebAuthn authenticators, subject to the enrollment policy | Multiple passkeys, subject to the authentication-methods policy |
| User verification | Always required. A missing UV flag is a failed ceremony. | `WebAuthnConfiguration.UserVerification`: `preferred` (default) or `required` | Authenticator setting, and a possession-factor constraint on the app sign-in policy | Inherent in the phishing-resistant methods. A custom strength can restrict AAGUID. |
| Attestation | `none` on purpose | Not enforced. Algorithms ES256 and RS256. | Optional hardware protection and certificate attestation on the authenticator | Attestation is how an AAGUID allow list is trustworthy. Synced passkeys do not attest. |
| Recovery | One saved code, then a new passkey. Not AAL2 recovery. | Keep a non-passkey first factor so a user who loses every passkey can still sign in and enroll again | Enrollment policy plus help-desk unlock. Do not leave SMS as a standing factor for in-scope workforce. | Temporary Access Pass to bootstrap, then register a passkey. TAP is not in the phishing-resistant strength. |
| Application-layer enforcement | This app is the verifier | App client allows only `ALLOW_USER_AUTH`, and the app accepts Cognito tokens | App sign-in policy on each app, not a network VPN | Conditional Access on each app or workload |

## Amazon Cognito (Essentials)

Sources:

- Feature plans: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-sign-in-feature-plans.html
- Authentication flows, including the passkey section: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
- `WebAuthnConfigurationType`: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_WebAuthnConfigurationType.html

Passkeys are off on the Lite plan. They exist on Essentials and Plus, only inside choice-based authentication. Managed login can run the ceremony, or the user-pools API can, using the same WebAuthn JSON this reference uses.

What has to be true before a user can register one:

- The user pool is Essentials or higher.
- The app client allows `ALLOW_USER_AUTH`.
- `SignInPolicy.AllowedFirstAuthFactors` includes `WEB_AUTHN` and at least one other factor. Cognito refuses a passkey-only first-factor list because registration needs an existing session. A user who has never signed in with a password, email OTP, or SMS OTP cannot enroll a passkey. This reference does the opposite on purpose: the passkey is the enrollment. That is reasonable for a greenfield relying party and is not how Cognito works.
- Sign-in still starts with a username. Discoverable, username-less ceremony is not the Cognito flow. Managed login asks for the username, checks that a passkey exists, then prompts. This reference offers both shapes. The username-first button is the Cognito-shaped one.

Configuration that matches this demo’s UV rule:

```json
{
  "SignInPolicy": {
    "AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]
  },
  "ExplicitAuthFlows": ["ALLOW_USER_AUTH"],
  "WebAuthnConfiguration": {
    "RelyingPartyId": "auth.example.com",
    "UserVerification": "required",
    "FactorConfiguration": "MULTI_FACTOR_WITH_USER_VERIFICATION"
  }
}
```

`UserVerification` defaults to `preferred`. Leave it there and a passkey with no UV gesture still succeeds, which is a single-factor cryptographic authenticator under SP 800-63B-4 Appendix B. Set `required` when the passkey is supposed to count as multi-factor.

`FactorConfiguration` defaults to single-factor. `MULTI_FACTOR_WITH_USER_VERIFICATION` is what makes a UV passkey satisfy the user pool’s MFA requirement. Cognito does not use a passkey as a second step after a password. OTP first factors and required MFA do not combine. If the pool requires MFA and the user has an MFA preference, they cannot start with an OTP. Read “Things to know about user pool MFA” in the authentication-flows page before you turn both on.

The RP ID is the domain the passkey is bound to. With managed login and a custom domain, it defaults to that custom domain’s FQDN. It can be the prefix domain, or another domain you choose that is not on the public suffix list. Passkeys for a mobile app also need the platform association file on that domain. Changing the RP ID later orphans every passkey. Set it before launch.

Registration with managed login, after some other sign-in has established a session:

```text
https://auth.example.com/passkeys/add?client_id=...&redirect_uri=...
```

Registration with the API is `StartWebAuthnRegistration` (options) and `CompleteWebAuthnRegistration`, both authorized with the user’s access token.

Sign-in:

```json
{
  "AuthFlow": "USER_AUTH",
  "AuthParameters": {
    "USERNAME": "ada",
    "PREFERRED_CHALLENGE": "WEB_AUTHN"
  },
  "ClientId": "..."
}
```

Cognito returns a `WEB_AUTHN` challenge. The app runs `navigator.credentials.get` and sends the `AuthenticationResponseJSON` back as `ChallengeResponses.CREDENTIAL` with the same username and the session from the challenge response.

Cognito does not enforce attestation. Treat that like this demo’s `none` attestation: acceptable for a broad population, not an AAL3 proof. Synced passkeys are allowed. If a workload needs device-bound keys, Cognito is the wrong control plane for that restriction today. Put those users on an IdP that can allow-list AAGUIDs, or keep them on PIV.

## Okta

Sources:

- Phishing-resistant authentication: https://help.okta.com/oie/en-us/content/topics/identity-engine/authenticators/phishing-resistant-auth.htm
- Create phishing-resistant app sign-in policies: https://help.okta.com/oie/en-us/content/topics/identity-engine/authenticators/pr-set-up-policies.htm
- Configure the Passkey (FIDO2 WebAuthn) authenticator: https://help.okta.com/oie/en-us/content/topics/identity-engine/authenticators/configure-passkeys.htm
- Passkey access controls, including user verification: https://help.okta.com/oie/en-us/content/topics/identity-engine/authenticators/passkeys-access-controls.htm
- Authentication method chain: https://help.okta.com/oie/en-us/content/topics/identity-engine/policies/authentication-method-chain.htm

Okta treats Passkey (FIDO2 WebAuthn) as a possession factor plus a biometric or knowledge factor. One passkey with user verification can satisfy an app sign-in rule that asks for two factor types, when the possession constraints below are set. Okta FastPass is the other authenticator Okta documents as phishing-resistant. FastPass has platform exceptions: a managed macOS SSO extension for Safari, some WebViews that cannot do the check, Universal Windows Platform apps that need a script, and routers that do DNS rebind protection. A declined FastPass phishing attempt is a system-log event. Do not assume every in-app browser inherits it.

To line up with this reference:

1. Enable Passkey (FIDO2 WebAuthn). Set user verification to **Required** for both enrollment and authentication. Okta’s default is Preferred, which allows an authenticator that cannot verify the user. Required matches `userVerification: "required"`.
2. Authenticator enrollment policy: Passkey required for the in-scope group, or optional during a pilot and required before enforcement. New users need an enrollment rule that allows enrollment from Okta and from apps.
3. App sign-in policy on each protected app, including the Okta dashboard if that is in scope. The published pattern for a phishing-resistant dashboard rule is: user must authenticate with any two factor types, and the possession-factor constraints are **Phishing resistant**, **Require user interaction**, and **Require biometric user verification**. Put that rule above any password-plus-OTP rule.
4. For a sensitive app, an authentication method chain can require two phishing-resistant methods in order, for example passkey then FastPass. That is step-up, analogous to the fresh assertion this reference demands before a passkey is removed.

The constraint is named “Require biometric user verification.” WebAuthn user verification can be a PIN rather than a biometric. In a pilot, confirm whether a PIN-only security key satisfies that named constraint in your org. If it does not, keep “Phishing resistant” and “Require user interaction,” require UV on the authenticator, and decide explicitly whether PIN-only keys are in scope. Do not discover this on cutover day.

Okta can also ask for device-bound keys and certificate attestation. Turn those on only for populations that have the hardware. Requiring attestation from a public or lightly managed population repeats the mistake SP 800-63B-4 Appendix B warns about: people fall back to SMS.

Synced passkeys are still phishing-resistant in Okta’s model and still lack device binding and attestation. Same AAL2-versus-AAL3 split as Appendix B.

## Microsoft Entra ID

Sources:

- Authentication strengths: https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths
- Phishing-resistant MFA for administrator roles: https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa
- Enable passkeys (FIDO2): https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2
- Custom strength and AAGUID: https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strength-advanced-options
- How a strength is evaluated: https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strength-how-it-works

Entra has three built-in strengths. They cannot be edited. Microsoft extends them when new methods appear.

| Combination | MFA | Passwordless MFA | Phishing-resistant MFA |
| --- | --- | --- | --- |
| Passkey (FIDO2 security key) | yes | yes | yes |
| Windows Hello for Business or platform credential | yes | yes | yes |
| Certificate-based authentication (multifactor) | yes | yes | yes |
| Microsoft Authenticator phone sign-in | yes | yes | no |
| Temporary Access Pass | yes | no | no |
| Password plus OTP, voice, or push | yes | no | no |
| SMS sign-in, password alone | no | no | no |

The phishing-resistant built-in is the control that matches M-22-09 for workforce apps. Microsoft’s passkey documentation says Entra supports both device-bound passkeys (security keys, Microsoft Authenticator) and synced passkeys (iCloud Keychain, Google Password Manager). Synced passkeys are to be treated as phishing-resistant and as unattested. That matches Appendix B for AAL2 and does not meet AAL3. A custom authentication strength that allows passkeys only for specific AAGUIDs is how you keep a privileged app on known device-bound keys. Build that allow list from keys you have actually purchased and enrolled. An empty or wrong AAGUID locks the tenant out of the app.

Conditional Access does not, by itself, remove the password box. Strength is evaluated when the token for the resource is issued. A user can start with a password and is then asked for a method that satisfies the strength. To make the passkey the normal path, enable the passkey authentication method, run a registration campaign, and only then move the Conditional Access policy from report-only to on. Microsoft’s admin guidance says to register the methods, or have Temporary Access Pass ready, before a policy requires them. Otherwise the people who can turn the policy off are locked out.

Temporary Access Pass is the recovery and bootstrap tool. It is single- or multi-use, time-boxed, and it is not a phishing-resistant standing authenticator. Hand it out from a verified help-desk process. Do not mail it and ask the user to type it into a site named by a caller.

Passkeys (FIDO2) do not need a paid Entra ID license. Conditional Access itself does. A Free tenant can enable the method and still be unable to require the strength. Check the license before you promise enforcement.

Multiple Conditional Access policies in the same sign-in all apply. Two strengths that allow different methods can force the user to satisfy both. Design the set as one story.

## What the IdP does not finish for you

- The application still has to reject a token or session that was not issued under the phishing-resistant rule. A policy that protects the IdP portal and not the finance app has not moved MFA to the application layer.
- Recovery design is still yours: two channels or proofing if you need SP 800-63B-4 §4.2.3.2, a help-desk standard, and a notification that does not travel on the same channel as the reset.
- Device signals (M-22-09’s third identity action) are a separate Conditional Access or Okta device check. None of the passkey switches above collect them.
- RP ID, redirect URIs, and custom domains have to be chosen before the first passkey is enrolled. Rotating them is a re-enrollment project.
