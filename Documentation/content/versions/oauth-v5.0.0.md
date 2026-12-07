---
title: AuthEndpoints.OAuth 5.0.0
description: The GitHub and Google provider packages for AuthEndpoints 5.0. The External.OAuth shim is no longer published.
date: 2026-12-07
tag: oauth-v5.0.0
---

From 5.0 the provider packages are released on `oauth-v*` tags. 4.x released them, together with the `AuthEndpoints.External.OAuth` shim, on `external-oauth-v*` tags. There is no change since [oauth-v5.0.0-preview.1](/changelog).

### AuthEndpoints.OAuth.GitHub and AuthEndpoints.OAuth.Google

- **Require AuthEndpoints 5.0**, `[5.0.0, 6.0.0)`. The 4.0.1 packages accept only `AuthEndpoints` below 5.0.0, so update them together with the core.
- No other change. They still only register the GitHub or Google handler, and the host maps the routes.

### AuthEndpoints.External.OAuth

- **Not published for 5.0.** Its endpoints have been part of `AuthEndpoints` since 4.0. With AuthEndpoints 5.0, any reference to it fails the build with `AE4000`. Remove the reference; no code changes are needed. See [Upgrade to 5.0](/getting-started/upgrading-to-5#authendpointsexternaloauth-is-no-longer-published).

### Links

- [AuthEndpoints 5.0.0](/changelog)
- [Compare](https://github.com/madeyoga/AuthEndpoints/compare/v4.0.1...oauth-v5.0.0)
- [External OAuth docs](/modules/external-oauth/)
