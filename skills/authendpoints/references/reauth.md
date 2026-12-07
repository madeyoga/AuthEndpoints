# Require step-up

`POST /manage/info`, `POST /manage/2fa`, `POST /manage/password`, `DELETE /manage/password`, signed-in passkey changes, and external unlink require a sign-in plus ReAuth for that same user, and CSRF where the route attaches the filter. `POST /confirmIdentity` accepts one proof: password, authenticator code, recovery code, passkey assertion, or `emailCode` when email-code step-up is available.

Success returns `reauthToken`. Cookie sign-in also sets the `AuthEndpoints.ReAuth` cookie. An `Authorization: Bearer` confirm that a scheme in `AuthEndpointsAntiforgeryOptions.BearerSchemes` (default: Identity bearer and JWT) authenticates returns the token only. Keep the token in memory. Send it as `X-AuthEndpoints-Reauth`. The proof carries the user's security stamp, so a stamp change (a password reset, `UpdateSecurityStampAsync`, or a change made in another session) cancels it. The routes that change the stamp on the caller's own request renew the caller's proof with its original expiry: `POST /manage/2fa`, a password change on `POST /manage/info`, and setting or removing a password (`POST /manage/password`, `DELETE /manage/password`). A ReAuth cookie is reissued, and a token sent in `X-AuthEndpoints-Reauth` comes back renewed in that response header (see the `POST /auth/manage/2fa` note in [routes.md](routes.md)). Other sessions' proofs end. External unlink does not renew the proof, so the client completes step-up again after it.

Pair `.RequireReauth()` with an authorization requirement that signs the user in. `ReAuthPolicy` adds no authentication schemes. A signed-in caller without step-up gets `403`.

Module: [ReAuth](https://authendpoints.harten.id/modules/reauth).
