<p align="center">
  <img src="https://raw.githubusercontent.com/madeyoga/AuthEndpoints/main/.github/assets/banner.png" alt="AuthEndpoints: authentication library for ASP.NET Core Identity" width="100%">
</p>

# AuthEndpoints

<p>
  <a href="https://github.com/madeyoga/AuthEndpoints/actions/workflows/dotnet.yml"><img src="https://github.com/madeyoga/AuthEndpoints/actions/workflows/dotnet.yml/badge.svg?branch=main" alt="Build"></a>
  <a href="https://www.nuget.org/packages/AuthEndpoints"><img src="https://img.shields.io/nuget/v/AuthEndpoints.svg?style=flat&colorA=18181B&colorB=14B8A6" alt="Version"></a>
  <a href="https://www.nuget.org/packages/AuthEndpoints"><img src="https://img.shields.io/nuget/dt/AuthEndpoints.svg?style=flat&colorA=18181B&colorB=14B8A6" alt="Downloads"></a>
  <a href="https://github.com/madeyoga/AuthEndpoints/blob/main/LICENSE"><img src="https://img.shields.io/github/license/madeyoga/AuthEndpoints.svg?style=flat&colorA=18181B&colorB=14B8A6" alt="License"></a>
  <a href="https://authendpoints.harten.id/v4/"><img src="https://img.shields.io/badge/Docs-18181B?logo=dotnet" alt="Docs"></a>
</p>

AuthEndpoints is an authentication library for ASP.NET Core Identity that gives you ready-made login, register, refresh, 2FA, passkey and password reset endpoints. It is for your own web and mobile clients. You keep ASP.NET Core Identity, your user type, and your database. Built for first-party SPAs, mobile apps, and APIs. 

- Cookie sessions for browser apps, and JWT bearer sessions with refresh for token clients
- Two-factor authentication, passkeys (WebAuthn), and email-code sign-in
- Account lifecycle: register, confirm email, reset password, manage account, and step-up ReAuth
- Hardening: rate limits, antiforgery, lockout-aware login, and refresh-token reuse detection
- GitHub and Google sign-in. See [External OAuth](https://authendpoints.harten.id/v4/modules/external-oauth/)

## Why not MapIdentityApi?

`MapIdentityApi` maps one fixed set of Identity API endpoints. AuthEndpoints covers register, login, refresh, and password reset, and adds cookie sessions, JWT bearer sessions, passkeys, logout, and a choice of which routes to map.

The route-by-route comparison is in [AuthEndpoints compared with MapIdentityApi](https://authendpoints.harten.id/v4/concepts/compare/). 

## Getting started

Requires .NET 10, ASP.NET Core Identity, and EF Core.

```bash
dotnet add package AuthEndpoints --version "4.*"
```

`4.*` installs the newest 4.x. Without `--version`, the command installs 5.x.

```cs
builder.Services.AddDbContext<AppDbContext>(/* your provider */);

builder.Services.AddPasswordAuth<AppUser, AppDbContext>(o =>
{
    o.Passkeys.ServerDomain = "example.com"; // omit to leave passkeys off
});

builder.Services.AddTransient<IEmailSender<AppUser>, MyEmailSender>();

var app = builder.Build();

app.UseAuthEndpoints();
app.MapPasswordAuth<AppUser>();

app.Run();
```

This maps register, login, logout, email confirmation, password reset, ReAuth, and account management (`/auth/manage/info`, `/auth/manage/2fa`, `POST` and `DELETE /auth/manage/password`) under `/auth`, plus passkeys under `/auth/passkeys` when `ServerDomain` is set. See the [endpoint reference](https://authendpoints.harten.id/v4/modules/endpoints) for every route.

## Documentation

Guides, route tables, and production setup are at [https://authendpoints.harten.id/v4/](https://authendpoints.harten.id/v4/).

## AI agents

The package includes a coding-agent skill that matches its version. To copy it into `.agents/skills`, run [`dotnet-package-skills`](https://devblogs.microsoft.com/dotnet/delivering-skills-in-nuget-packages/) in your app's repository:

```bash
dotnet-package-skills install
```

See [AI agents](https://authendpoints.harten.id/v4/getting-started/ai-agents/).

## Contribute

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and look for issues labeled [good first issue](https://github.com/madeyoga/AuthEndpoints/labels/good%20first%20issue) to get started.

## License

This project is licensed under the [MIT License](https://github.com/madeyoga/AuthEndpoints/blob/main/LICENSE).
