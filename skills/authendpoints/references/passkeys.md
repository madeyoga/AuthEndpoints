# Add passkeys

Call `.AddPasskeys(p => p.ServerDomain = "example.com")` on `AddAuthEndpoints`. Routes are under `/auth/passkeys`. `SignUp = false` leaves out `register/options` and `register`. `Management = false` leaves out the signed-in routes. Register and login finish in the mapped session. On a cookie session, register and login always use the application cookie, whatever `useCookies` says. Cookie passkey register returns `{ "credentialId" }`. When the account can sign in, the response also sets the application cookie. When it cannot, the body is still `credentialId` and the response sets no session. A JWT session that can sign in returns `accessToken` and `tokenType` `Bearer`, plus the refresh token for the configured transport. That body has no `credentialId`. Every cookie flag returns that same JWT body. When the account cannot sign in, JWT register returns an empty `200`.

## Two-factor after a passkey

By default passkey sign-in skips 2FA: Identity requires user verification (`IdentityPasskeyOptions.UserVerificationRequirement` `"required"`), so the passkey is two factors. Do not lower that requirement. `.AddPasskeys(p => p.SkipTwoFactor = false)`, or `Configure<AuthEndpointsPasskeyOptions>(o => o.SkipTwoFactor = false)` on a composed host, asks a user with 2FA on for a code:

1. `POST /auth/passkeys/login` `{ "credentialJson" }` returns `401` problem title `RequiresTwoFactor` with extension `twoFactorTicket` (JWT also adds `requiresTwoFactor: true`). No session is issued.
2. `POST /auth/passkeys/login` `{ "twoFactorTicket", "twoFactorCode" }` or `{ "twoFactorTicket", "twoFactorRecoveryCode" }`, no `credentialJson`, same CSRF rule. The response is the normal passkey sign-in. The `useCookies` / `useSessionCookies` flags come from step 1 (the ticket carries them).

The ticket is Data Protection-protected, lasts 5 minutes, and a security-stamp change voids it. It is not single-use (like a password resent with a code, it works with any valid code until it expires) and not a ReAuth proof. A user store without security stamps cannot finish this step (`401`), since its tickets could not be voided. A wrong code or a bad ticket is `401` `Invalid credentials.`; a wrong code counts toward lockout. Both `credentialJson` and a ticket, a ticket without a code, a code without a ticket, or both codes is `400` title `Invalid Request`. A remembered browser (application-cookie sign-in with Identity's remember-client cookie) skips step 2, and step 2 with an authenticator code on a persistent application cookie sets that cookie. Passkey register is unchanged. GitHub and Google sign-in still skip 2FA. With `SkipTwoFactor` `true` and user verification not `"required"`, mapping passkey sign-in logs one warning on the `AuthEndpoints` category.

The default user id is `Guid.NewGuid()` (UUID v4). `AddPasskeyRegisterOptionsEndpoints`, `AddPasskeySignInEndpoints`, `AddPasskeySignUpEndpoints`, and `AddPasskeyEndpoints` register `DefaultPasskeyUserIdFactory` when no factory is registered. `POST /passkeys/register/options` uses that factory. Call `AddPasskeyUserIdFactory` to replace it, before or after those methods. Passwordless register that creates a user sends the same confirmation email as password register. The completer skips a session until the account can sign in.

`POST /auth/passkeys/requestOptions` takes optional JSON `{ "email" }`. An empty or unknown email still returns `200` options. An email can reveal passkeys through `allowCredentials`. Omit `email` for discoverable login.

Rename trims the name and rejects more than 200 characters. Delete returns validation problem `LastSignInMethod` when that passkey is the only remaining sign-in method. A password, another passkey, an external login, or email code can remain. Email code counts only when email-code sign-in is mapped and the email is confirmed.

| Method | Path | Auth | CSRF | ReAuth | Rate limit |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/auth/passkeys/creationOptions` | Yes | Yes | Yes | `Passkey.ObtainOptions` |
| `POST` | `/auth/passkeys/requestOptions` | | Cookie or JWT cookie refresh | | `Passkey.ObtainOptions` |
| `POST` | `/auth/passkeys/register/options` | | Cookie or JWT cookie refresh (on `MapAuthEndpoints`; the shared `MapPasskeyRegisterOptionsEndpoints` always requires it) | | `Passkey.ObtainOptions` |
| `POST` | `/auth/passkeys/register` | | Cookie or JWT cookie refresh | | `Passkey.Register` |
| `POST` | `/auth/passkeys/login` | | Cookie or JWT cookie refresh | | `Login` |
| `POST` | `/auth/passkeys/` | Yes | Yes | Yes | `Passkey.Register` |
| `GET` | `/auth/passkeys/` | Yes | | | |
| `PATCH` | `/auth/passkeys/` | Yes | Yes | Yes | |
| `DELETE` | `/auth/passkeys/{credentialIdUrl}` | Yes | Yes | Yes | |

`Passkey.ObtainOptions` is 5 requests per minute per IP. `Passkey.Register` is 3 requests per minute per IP. The ceremony state cookie is `Identity.TwoFactorUserId`. The client sends that single-use cookie from the options call to the verify call. A ReAuth credential alone leaves the signed-in passkey routes unauthorized.

`MapPasskeySignInEndpoints<TUser>(string?)` sets the confirm-email endpoint name. A string that matches a completer name still sets that endpoint name, and map time logs a warning on the `AuthEndpoints` category. Pass `AuthEndpointsSession` to select a session. For a custom sign-in, implement `ISignInCompleter<TUser>`, register it with `AddSignInCompleter`, and pass its name to the map.

The builder registers the split passkey and password modules, not the bundles. An extra `MapCookieAuthEndpoints` on this host throws `Call AddPasswordEndpoints before MapCookieAuthEndpoints.` An extra `MapIdentityManagementApi` throws `Call AddPasswordEndpoints before MapPasswordEndpoints.`

Module: [Passkeys](https://authendpoints.harten.id/modules/passkeys).
