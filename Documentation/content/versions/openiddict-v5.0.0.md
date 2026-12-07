---
title: AuthEndpoints.OpenIddict 5.0.0
description: The first stable release of the OAuth server, for AuthEndpoints 5.0, with its EF Core storage in a new package and Native AOT support.
date: 2026-12-07
tag: openiddict-v5.0.0
---

This is the first stable release of `AuthEndpoints.OpenIddict`. It follows the core's major version, so it goes from `4.0.0-preview.6` to `5.0.0`. Its known gaps are listed under [Limitations](https://github.com/madeyoga/AuthEndpoints/tree/main/src/AuthEndpoints.OpenIddict#limitations). Closing them is additive, and planned work is in the [open AuthEndpoints.OpenIddict issues](https://github.com/madeyoga/AuthEndpoints/issues?q=is%3Aissue%20is%3Aopen%20%22AuthEndpoints.OpenIddict%22).

### Breaking changes

- **AuthEndpoints 5.0 is required**, `[5.0.0, 6.0.0)`.
- **EF Core storage is a separate package.** OpenIddict's EF Core stores, the EF Core OAuth stores, and `UseAuthEndpointsOpenIddict<TUser>()` moved to the new `AuthEndpoints.OpenIddict.EntityFrameworkCore` package, released under the same version. `AddOAuthServer<TUser, TContext>(…)` becomes `AddOAuthServer<TUser>(…).AddEntityFrameworkStores<TContext>()`, and the same for `AddAuthEndpointsOpenIddict`. The server reaches storage through store interfaces such as `IOAuthRequestStore<TKey>` and `IOAuthDeveloperAppStore<TKey>` (#410). See [Upgrade to 5.0](/getting-started/upgrading-to-5#authendpointsopeniddict-storage-is-a-separate-package).
- **`OAuthServerServiceCollectionExtensions.ValidationScheme` is removed.** It was obsolete since 4.0.0-preview.6. Use `OAuthServerConstants.AccessTokenScheme`, which has the same value (#512).

### Security

- **Outdated sign-in sessions.** At `/connect/authorize`, a sign-in cookie whose security stamp is out of date is treated as signed out, and it cannot approve a pending request (#507).

### Native AOT

- `AddOAuthServer<TUser, TKey>()` and `UseAuthEndpointsOpenIddict<TUser, TKey>()` take the key type at compile time, and the routes use the source-generated `OAuthServerJson.TypeInfoResolver`. The `<TUser>` forms keep working on the JIT (#409, #496, #499, #501). See [Give the key type](/modules/openiddict#give-the-key-type-native-aot).

### Packages

- **AuthEndpoints.OpenIddict** and **AuthEndpoints.OpenIddict.EntityFrameworkCore** (new) `5.0.0`

### Links

- [AuthEndpoints 5.0.0](/changelog)
- [Compare](https://github.com/madeyoga/AuthEndpoints/compare/openiddict-v4.0.0-preview.6...openiddict-v5.0.0)
- [OAuth server docs](/modules/openiddict)
