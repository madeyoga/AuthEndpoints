# ReAuth step-up

A signed-in user must prove their identity again before changing password or other sensitive account fields. The client lists available methods, posts one proof, then sends the issued token on the mutation.

## Sub-features

- `auth-methods` reports `password: true` from `GET /identity/manage/authMethods` after cookie login.
- `confirm-password` returns `reauthToken` from `POST /identity/confirmIdentity` with `{ "password" }` and CSRF.
- `confirm-wrong` does not issue a token for the wrong password.
- `manage-without-reauth` rejects `POST /identity/manage/info` password change without ReAuth.
- `manage-with-reauth` changes the password when CSRF and `X-AuthEndpoints-Reauth` are present, after which the new password can log in.
- `accepted-proofs` lists `acceptedProofs` from `GET /identity/manage/authMethods`. With `AE_REAUTH_PROOF_POLICY=StrongestAvailable` on launch, an account with 2FA gets `400` `ProofNotAccepted` for `{ "password" }` (no lockout count), and a passkey account without 2FA can send `{ "password", "emailCode" }` (needs `AE_EMAIL_CODE=true`).
- `recover-authenticator` spends a recovery code on `POST /identity/manage/2fa/recovery` (no ReAuth), then `POST /identity/manage/2fa/recovery/complete` with a code from the returned `sharedKey` stores the new key and returns 10 new `recoveryCodes`. The grant is not a ReAuth proof.

## How to get to it (user POV)

- Cookie (or bearer) session first.
- `GET /identity/manage/authMethods`.
- `POST /identity/confirmIdentity` JSON with **exactly one** of `password`, `twoFactorCode`, `twoFactorRecoveryCode`, `credentialJson`, `emailCode`. Cookie clients also send CSRF.
- `emailCode` is available when `AE_EMAIL_CODE=true` and the account has no password, authenticator, or passkey. Send it with `POST /identity/confirmIdentity/emailCode/send` (no body, CSRF). The mailbox item has `purpose` `2` and no `linkUrl`. Confirm does not return `accessToken` and does not set `.AspNetCore.Identity.Application`.
- Send `X-AuthEndpoints-Reauth: <reauthToken>` on `POST /identity/manage/info` and `POST /identity/manage/2fa`. Cookie clients still send CSRF.
- Cookie clients also receive cookie `AuthEndpoints.ReAuth`. An `Authorization: Bearer` confirm returns `reauthToken` and does not set that cookie.

## Driving it with ae-http

Preconditions:

- Host is healthy.
- Cookie session for `EMAIL` / `PASS` (register + `/identity/login`).
- Cookie jar still has the application cookie.

- **Methods.** Run `ae-http.sh get /identity/manage/authMethods --out auth-methods`. Status is `200`. `password` is `true`.
- **Mutation without ReAuth.** `unset AE_REAUTH`. Do this before any successful confirm. A successful cookie confirm sets `AuthEndpoints.ReAuth`, and curl will send that cookie on the next POST even when `AE_REAUTH` is unset. Run `ae-http.sh post --csrf /identity/manage/info "{\"oldPassword\":\"${PASS}\",\"newPassword\":\"ChangedPass1!\"}" --out info-no-reauth`. Status is `401` or `403`.
- **Wrong password.** Run `ae-http.sh post --csrf /identity/confirmIdentity '{"password":"WrongPass1!"}' --out confirm-wrong`. Status is `401`. Body has no `reauthToken`.
- **Confirm.** Run `ae-http.sh post --csrf /identity/confirmIdentity "{\"password\":\"${PASS}\"}" --out confirm`. Status is `200`. Body has `reauthToken`. Headers set `AuthEndpoints.ReAuth`.
- **Mutation with ReAuth.** `export AE_REAUTH` from `confirm.body`. Run `ae-http.sh post --csrf /identity/manage/info "{\"oldPassword\":\"${PASS}\",\"newPassword\":\"ChangedPass1!\"}" --out info-reauth`. Status is `200`.
- **New password works.** `unset AE_REAUTH` and empty the jar (`: > "$AE_COOKIE_JAR"`). Run `ae-http.sh post /identity/login "{\"email\":\"${EMAIL}\",\"password\":\"ChangedPass1!\"}" --out login-new`. Status is `200` or `204`. Then `ae-http.sh get /identity/manage/info --out info-new` is `200`.
- **Traces.** Run `ae-http.sh traces`. Error spans and exception events are both zero. `ae-http.sh traces sql` lists `db.statement` for `confirmIdentity` and the manage mutation and flags a repeated identical statement in one trace.
- **Proof.** Keep `auth-methods.body`, `confirm.body` (`reauthToken`), `info-no-reauth.status` (401/403), `info-reauth.status` (`200`), `login-new.status`, and `traces-summary.txt`.

- **Recover the authenticator.** On a fresh account with 2FA on and a recovery code (turn 2FA on through `POST /identity/manage/2fa` with ReAuth, and keep the `recoveryCodes`), with no ReAuth cookie in the jar: `ae-http.sh post --csrf /identity/manage/2fa/recovery "{\"twoFactorRecoveryCode\":\"${CODE}\"}" --out recover-start`. Status is `200`; body has `recoveryGrant` and `sharedKey`; headers have `Cache-Control` with `no-store`. `ae-http.sh get /test/reauth --out recover-not-reauth` is `403`. Compute a TOTP from `sharedKey` (Base32, HMAC-SHA1, 30 s, 6 digits) and post `{ recoveryGrant, twoFactorCode }` to `/identity/manage/2fa/recovery/complete` (`--out recover-complete`). Status is `200` with 10 `recoveryCodes`. Posting the same grant again is `400` with title `RecoveryGrantInvalid`.

- **Strongest available.** Launch with `AE_REAUTH_PROOF_POLICY=StrongestAvailable` and `AE_EMAIL_CODE=true`. Turn 2FA on for a fresh account as in the recovery step. `GET /identity/manage/authMethods` lists `acceptedProofs` `["twoFactorCode"]`. `{ "password" }` on `confirmIdentity` is `400` with title `ProofNotAccepted` and an `acceptedProofs` extension. `{ "twoFactorCode" }` is `200`.

## Gotchas

- Confirm requires **exactly one** proof field. Sending password plus another field is 400.
- Cookie confirm and manage POSTs need CSRF **and** ReAuth. Clients that send `Authorization: Bearer` and no application cookie skip CSRF, unless the host reads that token from a cookie.
- ReAuth tokens are short-lived. Confirm immediately before the mutation.
- Cookie confirm stores `AuthEndpoints.ReAuth` in the jar. That cookie alone satisfies `RequireReauth()` on the next cookie request. The without-ReAuth step has to run before a successful confirm, or on a jar that does not contain that cookie. Bearer confirm (`Authorization: Bearer`, no application cookie) returns `reauthToken` and does not set the cookie.
- `/test/reauth` is only `.RequireReauth()`. It does not list sign-in schemes. A ReAuth cookie or header alone is rejected (`401`). A cookie sign-in from the authentication middleware without a matching proof is `403`. Library routes pair `.RequireReauth()` with the management authorize attribute. Prefer `manage/info` as the library-facing proof.
- Confirm is rate-limited (fixed window). Do not loop failed confirms.
- A proof is bound to the user's security stamp. `UpdateSecurityStampAsync`, a password change, or a reset makes the cookie and `X-AuthEndpoints-Reauth` token fail with `403` while the sign-in is still valid. A proof minted without the stamp claim is rejected.
