# Enterprise rollout playbook

How to take a workforce from passwords-plus-SMS to phishing-resistant passkeys without locking people out, and without keeping SMS “just in case” for the people M-22-09 says must stop using it.

This is a program plan for an IAM team. It is not legal advice, and it does not certify an agency as compliant. The normative sources are [OMB M-22-09](https://www.whitehouse.gov/wp-content/uploads/2022/01/m-22-09.pdf) (26 January 2022) and [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) (July 2025). The IdP mechanics are in [idp-patterns.md](idp-patterns.md). The ceremonies are in [sequences.md](sequences.md).

## Decide the target before buying keys

Two populations, two rules, from M-22-09’s identity actions:

| Population | Rule | Practical authenticator |
| --- | --- | --- |
| Staff, contractors, and partners on federal information systems | Phishing-resistant MFA is required. SMS, voice, OTP, and push are discontinued for routine self-service. | Passkey or PIV. UV required. |
| Public users of a government service | Phishing-resistant MFA must be offered. It is not required of every public user. | Passkey as an option beside a weaker method you have explicitly accepted. |

Then pick the assurance level from SP 800-63B-4, not from a vendor’s “phishing-resistant” label alone.

- **AAL2, phishing-resistant option.** A UV passkey, including a synced passkey that meets Appendix B. This is the right default for most workforce apps. Federal agencies still have to require the phishing-resistant option for staff, contractors, and partners, which is stronger than “offer it.”
- **AAL3.** Non-exportable key, phishing resistance, hardware isolation, FIPS 140, 12-hour session, about 15 minutes idle, full reauthentication. Synced passkeys are forbidden. A vendor strength that accepts iCloud or Google passkeys is not AAL3, even though it is phishing-resistant.

Write the choice down: which apps are AAL2, which are AAL3, whether synced passkeys are allowed at AAL2, and which AAGUIDs are allowed where they are not. Change control owns that record. The reference server’s `REJECT_BACKUP_ELIGIBLE` flag is a lab version of the AAL3 half of that decision, and it is not sufficient on its own. See [standards.md](standards.md).

M-22-09 also wants one device signal next to identity. Plan it, and do not pretend a passkey project delivered it.

## Phases

Each phase has an exit test. Do not start enforcement because the calendar said so.

### 1. Inventory

List every application that authenticates a person, who the IdP is, and which factor it actually accepts today. Include VPN, virtual desktop, privileged access, email, and the help-desk tool itself. Note anything that only understands passwords or RADIUS. Those apps cannot be “made phishing-resistant” by a Conditional Access policy that never sees them.

Count current methods: password, SMS, voice, OTP, push, passkey, PIV, certificate. The M-22-09 target for in-scope workforce is that the first four phishable methods stop being used for routine access.

Exit: a spreadsheet with an owner per app, the IdP, the current factor, and the target (AAL2 passkey, AAL3 device-bound, PIV, or “out of scope, public, phishable method retained on purpose”).

### 2. Foundation

Do this before a pilot user is enrolled.

- IdP configured as in [idp-patterns.md](idp-patterns.md), in report-only or with the new rule not yet first. User verification required. RP ID chosen and frozen.
- Authenticators: platform passkeys for the AAL2 population, and a purchased security-key model with a known AAGUID for anyone who needs device-bound keys. Order keys before the pilot, including spares at each site.
- Break-glass accounts. Two hardware keys in separate safes, dual control, no synced passkey, excluded from the daily policy only by an explicit exception that pages someone when it is used. Not a shared password.
- Help desk can perform the script below, and has its own phishing-resistant sign-in so a caller cannot reset the help desk by social engineering.
- Telemetry from the metrics table is landing in the same place as the rest of your identity logs.
- Notification path for “a passkey was added” and “recovery was used” that does not depend on the session that made the change (SP 800-63B-4 §4.6). Email to the work address plus a manager or ticket is the usual pair. SMS as the only notice recreates the channel you are trying to leave.
- Recovery design written down. If the account must be recoverable at AAL2, you need two different recovery methods, or one method plus a remaining factor, or repeat proofing (§4.2.3.2). A single recovery code, which is all this reference implements, is not that.
- Password policy, where passwords still exist at all: no composition rules, no periodic rotation (M-22-09 and SP 800-63B-4 §3.1.1).

Exit: a tabletop of “lost laptop on a Friday” run by the help desk against a test account, including the notification, and a break-glass sign-in that succeeded and paged.

### 3. Pilot

IT, security, and the help desk first, then a friendly business team. Executives and tier-0 admins are in this phase too. Entra’s own guidance is to put administrators on phishing-resistant MFA before the broad tenant, and to register the method before the policy requires it. An admin lockout is how these programs die.

Every pilot user registers two passkeys, or one passkey and PIV, before their old factor is removed. SP 800-63B-4 §4.1.2 says multiple authenticators shall be allowed and should be encouraged so recovery stays rare.

Measure registration failure, time to first success, and tickets per person. Fix the IdP and the instructions until a new pilot user succeeds without a call.

Exit: pilot cohort at or above the metric thresholds in the table below, and a written list of apps that failed because of WebViews, RDP, or a custom login. Those apps get a technical plan, not a policy exception by default.

### 4. Register in waves

Waves by organization, not by “whoever clicks the email.” Each wave gets the comms below, a week of supported registration, and office hours. Ship keys to people whose phones cannot create a platform passkey.

Do not disable SMS at the start of the wave. Disable it at the end, for people who have two phishing-resistant authenticators. People who refuse, or who cannot, get a dated exception from the system owner, not an indefinite “SMS allowed” group that grows.

Public-facing products are a different wave: add the passkey option, do not require it, and do not require attestation.

Exit: the wave’s in-scope users meet the coverage metric, and the exception list is named people with end dates.

### 5. Enforce, then remove the old methods

Turn the app sign-in policy or Conditional Access strength from report-only to enforce, app by app, after that app’s users have registered. Watch the failure log the same day.

Then discontinue SMS, voice, OTP, and push for routine self-service of staff, contractors, and partners. Leaving them enabled “for recovery” means an attacker who phishes the OTP has a better path than the passkey. Recovery belongs to the help-desk procedure and to Temporary Access Pass or an in-person code, not to a standing phishable factor.

M-22-09’s point about the network still applies: do not declare victory because the VPN now asks for a passkey while the application session is a password. The user authenticates to the application.

Exit: for in-scope workforce apps, a week of logs with no successful SMS, voice, OTP, or push sign-in, except dated break-glass events that were reviewed.

### 6. Operate

Quarterly: users with fewer than two authenticators, break-glass use, recovery volume, AAGUID drift, and apps that bypass the IdP. Revisit Appendix B if the sync-fabric story changed (a new password manager, a consumer Apple ID on a managed phone). Federal enterprise synced keys are supposed to live in an agency-controlled sync account on a managed device, not in a personal iCloud account.

When a passkey might be cloned, the signature counter moving backwards is a hint, not a verdict. Platform passkeys often report a counter of zero forever. A zero does not clear anyone, and it does not accuse anyone. A backwards non-zero counter is a reason to block that credential and call the user, which is what this reference does.

## Fallback

```mermaid
flowchart TD
  startNode[User cannot sign in]
  startNode --> still{Another registered passkey or PIV?}
  still -->|Yes| useOther[Sign in with the other authenticator and bind a replacement]
  still -->|No| who{In-scope workforce?}
  who -->|No, public user| publicPath[Use the published public recovery method. Passkey stays optional.]
  who -->|Yes| desk[Help desk, script below]
  desk --> proof{Identity proofed out of band?}
  proof -->|No| stopNode[Stop. Do not issue a code.]
  proof -->|Yes| grant[Time-boxed single-use bootstrap: TAP, in-person code, or supervised enrollment]
  grant --> bind[User registers a new passkey before the grant expires]
  bind --> revoke[Revoke the lost authenticator and notify on a second channel]
```

What is not a fallback for in-scope workforce routine access:

- SMS, voice, email OTP, or an authenticator-app push. M-22-09 says to discontinue those.
- A recovery code typed into a website that a caller told the user to open. The code is not phishing-resistant. This reference will not even open a session with one. A production help desk should not either.
- A shared break-glass password in a ticket.
- Disabling the Conditional Access policy for the whole group while you “look at it.”

Break-glass use is an incident-adjacent event. Page, review, re-lock the key.

## Help desk script

The agent’s tool is the IdP admin console, reached with the agent’s own passkey. The agent does not ask the user for a password, an OTP, or a passkey PIN.

1. Open a ticket in the user’s name only after the user is on a known number or in the room. A callback to the number in the directory, or in-person with a staff badge, is the proof. A caller ID and a convincing story are not.
2. Read back the username and the request: lost, stolen, or broken authenticator. If the user still has another passkey, stop and have them use it. That is binding a new authenticator under §4.1.2, not account recovery.
3. If they have no remaining phishing-resistant authenticator, this is recovery. Say so in the ticket. Confirm the proofing step you actually did.
4. Revoke or suspend the lost credential first if the story is theft.
5. Issue one bootstrap grant. Entra: Temporary Access Pass, shortest lifetime that lets them reach a browser, preferably one use. Okta: a help-desk enrollment unlock that still requires the passkey to be registered before any phishable factor would have been used. Cognito: the remaining non-passkey factor only if it is still in policy, otherwise an administrator-assisted sign-in that ends in passkey enrollment. This demo: a recovery code handed over in person, then the user must register a passkey within ten minutes.
6. Stay on the line or in the room until the new passkey has succeeded once. Watching them type a code into a site you did not name is a failure of this script.
7. Remove the bootstrap. Confirm at least two authenticators where the standard requires it.
8. Send the §4.6 notice to the directory email and the second address. The notice says what happened and who to call if it was not them. It does not contain a code.

If the caller will not do the proofing step, the agent’s line is: “I can’t reset this from the information in the call. Here is how to do it in person.” That sentence is the control.

## Comms

Three notes, sent by a channel the organization already uses for real operational mail. The first note is not the only copy of the instructions. The instructions also live on the intranet, because a mail-only link is what phishing imitates.

**Announcement, two weeks before a wave.** What is changing: sign-in for named apps will use a passkey instead of a text message. Why: a text message can be relayed to a fake site, and a passkey is bound to the real domain. What the user will need: their computer or phone, and ten minutes. What they will not need: a new password, a special character, or an authenticator-app reinstall. Where to get a hardware key if their device cannot do this. Who to call.

**The week of registration.** The three steps, with pictures of the real IdP prompt, not a look-alike. Ask them to register a second passkey or a key before they leave the page. Tell them the old text-message code stops on a named date. Tell them that IT will not call and ask them to read a code back.

**The day SMS ends.** One paragraph. If you registered, nothing else is required. If you did not, here is the help-desk path, and the app will refuse the text message. Do not include a “click here to sign in” button that goes anywhere but the known intranet host.

Language to avoid: “passwordless MFA,” “unphishable,” “AAL3,” and “zero trust complete.” Say “phishing-resistant sign-in with a passkey,” and name the apps.

## Metrics

Track them weekly during rollout and monthly after. Definitions matter more than the dashboard.

| Metric | Definition | During rollout | After |
| --- | --- | --- | --- |
| Phishing-resistant coverage | Share of in-scope users with at least one UV passkey, FIDO2 key, WHfB, or PIV used successfully in the last 30 days | Wave exit at 95 percent, exceptions named | 99 percent, exceptions reviewed monthly |
| Second authenticator | Share of those users with a second distinct phishing-resistant authenticator | Pilot exit at 90 percent. Wave exit at 80 percent, with a plan for the rest | 90 percent |
| Registration success | Successful enrollments divided by enrollment attempts, and median time from prompt to stored credential | Investigate any app under 90 percent success or over 3 minutes median | Watch regressions when browsers or IdP settings change |
| Help-desk passkey tickets | Tickets tagged passkey per 1,000 in-scope users per month | Falling through the wave. A spike means the instructions or the prompt changed | Steady and low. A sudden rise is an incident signal |
| Recovery events | Account recoveries that issued a bootstrap grant, per 1,000 users per month | Expect a bump at cutover | A sustained rise means people only have one authenticator, or theft |
| Residual phishable sign-ins | Successful SMS, voice, OTP, or push sign-ins to in-scope apps | Trend to zero before enforcement | Zero, except reviewed break-glass |
| Privileged coverage | Tier-0 and admin-role sign-ins that satisfied the phishing-resistant strength | 100 percent before broad enforcement | 100 percent |
| Time to revoke | Median time from a reported-lost authenticator to the credential being unusable | Under one business hour in the pilot | Same |
| Counter and attestation anomalies | Assertions rejected for a backwards counter, or an AAGUID outside the allow list | Every event reviewed | Every event reviewed |
| Break-glass use | Sign-ins on excepted accounts | Each one paged | Each one paged |

“Registered” is not “covered.” A passkey that was enrolled and never used again does not meet the coverage definition above. Cognito, Okta, and Entra can all show a credential that the user can no longer unlock.

## Traps

- Enforcing the strength before admins have a passkey.
- An exception group called “SMS allowed” with no owner and no end date.
- Calling a synced passkey AAL3 because the IdP’s phishing-resistant strength accepted it.
- Requiring attestation from a public audience and watching them go back to SMS. Appendix B says not to.
- Changing the RP ID, the custom domain, or the Entra passkey configuration after enrollment. Every existing passkey dies.
- A WebView, VDI, or RDP client that cannot do WebAuthn, discovered the morning of enforcement.
- Recovery codes stored in the same password manager as the only passkey, or in email.
- Measuring success by “we bought YubiKeys” rather than by the residual phishable sign-ins.

## What this repository is for during a rollout

Run it in a lab so the help desk and the IAM engineers can see a ceremony fail in a way they can explain: missing UV, wrong origin, a backwards counter, a recovery code that does not sign anyone in. It is not the system those users should enroll in. Production enrollment happens on the IdP in [idp-patterns.md](idp-patterns.md).
