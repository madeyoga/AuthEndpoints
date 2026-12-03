---
title: AuthEndpoints.OAuth 5.0.0-preview.1
description: The GitHub and Google provider packages and the External.OAuth shim, rebuilt against AuthEndpoints 5.0.0-preview.1.
date: 2026-12-03
badge: Preview
tag: external-oauth-v5.0.0-preview.1
---

### AuthEndpoints.OAuth.GitHub and AuthEndpoints.OAuth.Google

- **Require AuthEndpoints 5.0**, `[5.0.0-preview.1, 6.0.0)`. The 4.0.1 packages accept only `AuthEndpoints` below 5.0.0, so update them together with the core.
- No other change. They still only register the GitHub or Google handler, and the host maps the routes.

### AuthEndpoints.External.OAuth

- The forwarding shim, rebuilt with the same range. It still warns `AE4001`: remove the reference, because the endpoints are in `AuthEndpoints`.

### Links

- [AuthEndpoints 5.0.0-preview.1](/versions/v5.0.0-preview.1)
- [Compare](https://github.com/madeyoga/AuthEndpoints/compare/v4.0.1...external-oauth-v5.0.0-preview.1)
- [External OAuth docs](/modules/external-oauth/)
