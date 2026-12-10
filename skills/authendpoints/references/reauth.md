# Require step-up

`POST /manage/info`, `POST /manage/2fa`, `POST /manage/password`, `DELETE /manage/password`, signed-in passkey changes, and external unlink require a sign-in plus ReAuth for that same user, and CSRF where the route attaches the filter. `POST /confirmIdentity` accepts one proof: password, authenticator code, recovery code, passkey assertion, or `emailCode` when email-code step-up is available.

Success returns `reauthToken`. Cookie sign-in also sets the `AuthEndpoints.ReAuth` cookie. An `Authorization: Bearer` confirm that a scheme in `AuthEndpointsAntiforgeryOptions.BearerSchemes` (default: Identity bearer and JWT) authenticates returns the token only. Keep the token in memory. Send it as `X-AuthEndpoints-Reauth`. The proof carries the user's security stamp, so a stamp change (a password reset, `UpdateSecurityStampAsync`, or a change made in another session) cancels it. The routes that change the stamp on the caller's own request renew the caller's proof with its original expiry: `POST /manage/2fa`, a password change on `POST /manage/info`, and setting or removing a password (`POST /manage/password`, `DELETE /manage/password`). A ReAuth cookie is reissued, and a token sent in `X-AuthEndpoints-Reauth` comes back renewed in that response header (see the `POST /auth/manage/2fa` note in [routes.md](routes.md)). Other sessions' proofs end. External unlink does not renew the proof, so the client completes step-up again after it.

A recovery code is for a lost authenticator: `POST /manage/2fa/recovery` spends one and opens a short grant that only replaces the authenticator (see [routes.md](routes.md)). It still works as a `confirmIdentity` proof for compatibility.

A passkey proof needs user verification (a PIN or biometric checked by the authenticator) because `IdentityPasskeyOptions.UserVerificationRequirement` defaults to `required` in .NET 10. Identity rejects a touch-only assertion. Setting it to `preferred` or `discouraged` relaxes step-up too.

`GET /manage/authMethods` returns `acceptedProofs`: the proofs `confirmIdentity` accepts for this account (`passkey`, `twoFactorCode`, `password+emailCode`, `password`, `emailCode`, `twoFactorRecoveryCode`). Render only those. `AuthEndpointsReAuthOptions.ProofPolicy` is `AnyFactor` (any one factor, the 5.x default) or `StrongestAvailable` (with a passkey or 2FA, only the passkey or an authenticator code; a passkey account without 2FA may also send `password` and `emailCode` together). Under `StrongestAvailable`, a proof the account may not use returns `400` `ProofNotAccepted` with `acceptedProofs`, and does not count toward lockout. Startup fails for `StrongestAvailable` unless passkey user verification is `required`.

A proof is bound to the session that confirmed it when active sessions are on (`ae_sid`), and stops working while the account is locked out. `confirmIdentity` and both email-code sends answer with `Cache-Control: no-store`. Built-in cookie and Identity bearer sign-ins carry RFC 8176 `amr`: `pwd` or `mfa` (password), `pop` plus `mfa` when passkey user verification is `required` (passkey), `otp` (email code), `fed` (external).

Pair `.RequireReauth()` with an authorization requirement that signs the user in. `ReAuthPolicy` adds no authentication schemes. A signed-in caller without step-up gets `403`.

Module: [ReAuth](https://authendpoints.harten.id/modules/reauth).
