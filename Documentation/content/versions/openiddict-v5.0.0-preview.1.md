---
title: AuthEndpoints.OpenIddict 5.0.0-preview.1
description: The OAuth server moves to AuthEndpoints 5.0, with its EF Core storage in a new package and Native AOT support.
date: 2026-12-03
badge: Preview
tag: openiddict-v5.0.0-preview.1
---

The package follows the core's major version from this release on, so it goes from `4.0.0-preview.6` to `5.0.0-preview.1`.

### Breaking changes

- **AuthEndpoints 5.0 is required**, `[5.0.0-preview.1, 6.0.0)`.
- **EF Core storage is a separate package.** OpenIddict's EF Core stores, the EF Core OAuth stores, and `UseAuthEndpointsOpenIddict<TUser>()` moved to the new `AuthEndpoints.OpenIddict.EntityFrameworkCore` package, released under the same version. `AddOAuthServer<TUser, TContext>(…)` becomes `AddOAuthServer<TUser>(…).AddEntityFrameworkStores<TContext>()`, and the same for `AddAuthEndpointsOpenIddict`. The server reaches storage through store interfaces such as `IOAuthRequestStore<TKey>` and `IOAuthDeveloperAppStore<TKey>` (#410). See [Upgrade to 5.0](/getting-started/upgrading-to-5#authendpointsopeniddict-storage-is-a-separate-package).

### Native AOT

- `AddOAuthServer<TUser, TKey>()` and `UseAuthEndpointsOpenIddict<TUser, TKey>()` take the key type at compile time, and the routes use the source-generated `OAuthServerJson.TypeInfoResolver`. The `<TUser>` forms keep working on the JIT (#409, #496, #499, #501). See [Give the key type](/modules/openiddict#give-the-key-type-native-aot).

### Packages

- **AuthEndpoints.OpenIddict** and **AuthEndpoints.OpenIddict.EntityFrameworkCore** (new) `5.0.0-preview.1`

### Links

- [AuthEndpoints 5.0.0-preview.1](/versions/v5.0.0-preview.1)
- [Compare](https://github.com/madeyoga/AuthEndpoints/compare/openiddict-v4.0.0-preview.6...openiddict-v5.0.0-preview.1)
- [OAuth server docs](/modules/openiddict)
