using System.Security.Claims;
using AuthEndpoints;
using AuthEndpoints.EmailCode;
using AuthEndpoints.External.OAuth;
using AuthEndpoints.Identity;
using AuthEndpoints.Jwt;
using AuthEndpoints.OAuth.GitHub;
using AuthEndpoints.Passkey;
using AuthEndpoints.ReAuth;
using AuthEndpoints.Tests;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenTelemetry;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

var builder = WebApplication.CreateBuilder(args);

var dbName = builder.Configuration["TestDbName"] ?? "AuthEndpointsTests";
var hostMode = builder.Configuration["AE_HOST_MODE"] ?? "compose";
string[] knownHostModes = ["compose", "split", "external", "builder-cookie", "builder-jwt", "builder-bearer"];
if (!knownHostModes.Contains(hostMode, StringComparer.OrdinalIgnoreCase))
{
    throw new InvalidOperationException(
        $"Unknown AE_HOST_MODE '{hostMode}'. Use one of: {string.Join(", ", knownHostModes)}.");
}

var useSplit = string.Equals(hostMode, "split", StringComparison.OrdinalIgnoreCase);
var useExternal = string.Equals(hostMode, "external", StringComparison.OrdinalIgnoreCase);
AuthEndpointsSession? builderSession = hostMode.ToLowerInvariant() switch
{
    "builder-cookie" => AuthEndpointsSession.Cookie,
    "builder-jwt" => AuthEndpointsSession.Jwt,
    "builder-bearer" => AuthEndpointsSession.IdentityBearer,
    _ => null,
};
var emailCode = IsTruthy(builder.Configuration["AE_EMAIL_CODE"]);
var emailCodeSignUp = IsTruthy(builder.Configuration["AE_EMAIL_CODE_SIGNUP"]);
var emailCodeLink = builder.Configuration["AE_EMAIL_CODE_LINK"];
var requireConfirmedAccount = IsTruthy(builder.Configuration["AE_REQUIRE_CONFIRMED_ACCOUNT"]);
var confirmEmailRedirectUri = builder.Configuration["AE_CONFIRM_EMAIL_REDIRECT_URI"];
var confirmEmailAllowedOrigins = SplitCommaSeparated(builder.Configuration["AE_CONFIRM_EMAIL_ALLOWED_ORIGINS"]);
var dbPath = Path.Combine(Path.GetTempPath(), $"AuthEndpointsTests-{dbName}.sqlite");
// AE_PASSKEY_SKIP_TWO_FACTOR=false makes passkey sign-in ask for 2FA. AE_PASSKEY_USER_VERIFICATION overrides
// IdentityPasskeyOptions.UserVerificationRequirement (Identity's default is required).
var passkeySkipTwoFactor = !string.Equals(
    builder.Configuration["AE_PASSKEY_SKIP_TWO_FACTOR"], "false", StringComparison.OrdinalIgnoreCase);
var passkeyUserVerification = builder.Configuration["AE_PASSKEY_USER_VERIFICATION"];

builder.Services.AddDbContext<TestDbContext>(options =>
    options.UseSqlite($"Data Source={dbPath}"));

builder.Services.AddSingleton<CapturingEmailSender>();
builder.Services.AddSingleton<IEmailSender<TestAppUser>>(sp => sp.GetRequiredService<CapturingEmailSender>());
builder.Services.AddSingleton<IEmailCodeSender<TestAppUser>>(sp => sp.GetRequiredService<CapturingEmailSender>());
builder.Services.AddSingleton<IAccountSecurityNotifier<TestAppUser>>(sp => sp.GetRequiredService<CapturingEmailSender>());
builder.Services.AddSingleton<SoftwareWebAuthnAuthenticator>();
if (builder.Configuration["AE_REAUTH_PROOF_POLICY"] is { Length: > 0 } proofPolicy)
{
    var policy = Enum.Parse<ReAuthProofPolicy>(proofPolicy, ignoreCase: true);
    builder.Services.Configure<AuthEndpointsReAuthOptions>(o => o.ProofPolicy = policy);
}

if (builderSession is { } session)
{
    // AddAuthEndpoints / MapAuthEndpoints. RequireConfirmedAccount follows the library default (true)
    // unless AE_REQUIRE_CONFIRMED_ACCOUNT is set.
    var confirmed = string.IsNullOrWhiteSpace(builder.Configuration["AE_REQUIRE_CONFIRMED_ACCOUNT"])
        ? true
        : requireConfirmedAccount;
    var auth = builder.Services
        .AddAuthEndpoints<TestAppUser>(o =>
            ApplyEmailConfirmation(o, confirmEmailRedirectUri, confirmEmailAllowedOrigins))
        .AddEntityFrameworkStores<TestDbContext>()
        .ConfigureIdentity(identity => ConfigureTestIdentity(identity, confirmed))
        .AddPassword()
        .AddPasskeys(passkeys =>
        {
            passkeys.ServerDomain = "localhost";
            passkeys.SkipTwoFactor = passkeySkipTwoFactor;
        });
    if (emailCode)
    {
        auth.AddEmailCode(options => ConfigureEmailCode(options, emailCodeSignUp, emailCodeLink));
    }

    if (session == AuthEndpointsSession.Jwt)
    {
        auth.AddJwt(jwt => ConfigureJwt(jwt, builder.Configuration));
    }
    else if (session == AuthEndpointsSession.IdentityBearer)
    {
        auth.AddIdentityBearer();
    }
}
else if (useExternal)
{
    builder.Services
        .AddIdentityApiEndpoints<TestAppUser>(identity => ConfigureTestIdentity(identity, requireConfirmedAccount))
        .AddEntityFrameworkStores<TestDbContext>()
        .AddDefaultTokenProviders();
    builder.Services.AddPasswordSignInEndpoints();
    builder.Services.AddCookieSessionEndpoints();
    builder.Services.AddAccountManagementEndpoints();
    builder.Services.AddAuthEndpointsEntityFrameworkStores<TestAppUser, TestDbContext>();
    builder.Services.AddEmailCodeEndpoints<TestAppUser>(options =>
        ConfigureEmailCode(options, emailCodeSignUp, emailCodeLink));
    builder.Services.AddExternalAuthEndpoints<TestAppUser>(options =>
        {
            options.DefaultReturnUrl = "/";
            options.AllowedReturnUrlOrigins.Add("https://app.example.com");
        })
        .AddGitHub(github =>
        {
            github.ClientId = "test-client";
            github.ClientSecret = "test-secret";
        });
}
else if (useSplit)
{
    builder.Services
        .AddIdentityApiEndpoints<TestAppUser>(identity => ConfigureTestIdentity(identity, requireConfirmedAccount))
        .AddEntityFrameworkStores<TestDbContext>()
        .AddDefaultTokenProviders();
    builder.Services.AddPasswordEndpoints();
    builder.Services.AddCookieSessionEndpoints();
    builder.Services.AddAccountManagementEndpoints();
    builder.Services.AddAuthEndpointsEntityFrameworkStores<TestAppUser, TestDbContext>();
    builder.Services.AddEmailCodeEndpoints<TestAppUser>(options =>
        ConfigureEmailCode(options, emailCodeSignUp, emailCodeLink));
    builder.Services.AddPasskeyEndpoints<TestAppUser>();
    builder.Services.AddAuthEndpointsEntityFrameworkStores<TestAppUser, TestDbContext>();
    builder.Services.AddJwtEndpoints<TestAppUser>(options => ConfigureJwt(options, builder.Configuration));
    builder.Services.AddOptions<AuthEndpointsOptions>()
        .Configure(o => ApplyEmailConfirmation(o, confirmEmailRedirectUri, confirmEmailAllowedOrigins));
}
else
{
    builder.Services
        .AddIdentityApiEndpoints<TestAppUser>(identity => ConfigureTestIdentity(identity, requireConfirmedAccount))
        .AddEntityFrameworkStores<TestDbContext>()
        .AddDefaultTokenProviders();

    builder.Services.AddAuthEndpointsEntityFrameworkStores<TestAppUser, TestDbContext>();

    builder.Services.AddJwtEndpoints<TestAppUser>(options => ConfigureJwt(options, builder.Configuration));

    builder.Services.AddAuthorization();
    builder.Services.AddAntiforgery();
    builder.Services.AddCookieAuthEndpoints();
    builder.Services.AddBearerSessionEndpoints();
    builder.Services.AddPasskeyEndpoints<TestAppUser>();
    if (emailCode)
    {
        builder.Services.AddAuthEndpointsEntityFrameworkStores<TestAppUser, TestDbContext>();
        builder.Services.AddEmailCodeEndpoints<TestAppUser>(options =>
            ConfigureEmailCode(options, emailCodeSignUp, emailCodeLink));
    }
    builder.Services.AddOptions<AuthEndpointsOptions>()
        .Configure(o => ApplyEmailConfirmation(o, confirmEmailRedirectUri, confirmEmailAllowedOrigins));
}

if (builderSession is null && !passkeySkipTwoFactor)
{
    builder.Services.Configure<AuthEndpointsPasskeyOptions>(passkeys => passkeys.SkipTwoFactor = false);
}

if (!string.IsNullOrWhiteSpace(passkeyUserVerification))
{
    builder.Services.Configure<IdentityPasskeyOptions>(passkeys =>
        passkeys.UserVerificationRequirement = passkeyUserVerification);
}

ConfigureOpenTelemetry(builder);

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<TestDbContext>();
    await db.Database.EnsureDeletedAsync();
    await db.Database.EnsureCreatedAsync();
}

if (builderSession is { } mappedSession)
{
    app.UseAuthEndpoints();
    app.MapAuthEndpoints<TestAppUser>(builder.Configuration["AE_BUILDER_PATH"] ?? "/auth", mappedSession);
}
else if (useExternal)
{
    app.UseAuthentication();
    app.UseAuthorization();
    app.UseRateLimiter();
    app.UseAntiforgery();

    var external = app.MapGroup("/auth/external");
    external.MapExternalAuthProvider<TestAppUser>("GitHub");
    external.MapExternalAccountEndpoints<TestAppUser>();

    var auth = app.MapGroup("/auth");
    auth.MapPasswordSignInEndpoints<TestAppUser>();
    auth.MapCookieSessionEndpoints<TestAppUser>();
    auth.MapAccountManagementEndpoints<TestAppUser>();
}
else if (useSplit)
{
    app.UseAuthentication();
    app.UseAuthorization();
    app.UseRateLimiter();
    app.UseAntiforgery();

    app.MapGroup("/web").MapSignInEndpoints<TestAppUser>(AuthEndpointsSession.Cookie);
    app.MapGroup("/app").MapSignInEndpoints<TestAppUser>(AuthEndpointsSession.Jwt);
    app.MapSharedAuthEndpoints<TestAppUser>();
}
else
{
    app.UseAuthentication();
    app.UseAuthorization();
    app.UseRateLimiter();
    app.UseAntiforgery();

    app.MapGroup("/auth").MapJwtAuthEndpoints<TestAppUser>();

    var identity = app.MapGroup("/identity");
    identity.MapIdentityManagementApi<TestAppUser>();
    identity.MapCookieAuthEndpoints<TestAppUser>();
    if (emailCode)
    {
        identity.MapEmailCodeEndpoints<TestAppUser>();
    }

    var identityBearer = app.MapGroup("/identity/bearer");
    identityBearer.MapIdentityManagementApi<TestAppUser>(
        $"MapIdentityManagementApi-bearer-{nameof(TestAppUser)}-confirmEmail");
    identityBearer.MapBearerAuthEndpoints<TestAppUser>();

    app.MapGroup("/account").MapPasskeyEndpoints<TestAppUser>();
}

MapTestOnlyEndpoints(app);

app.Run();

static void ConfigureJwt(SimpleJwtOptions options, IConfiguration configuration)
{
    options.SigningOptions.SymmetricKey = "TestOnly_AuthEndpoints_Jwt_SigningKey_32chars!";

    var transport = configuration["AE_JWT_REFRESH_TRANSPORT"];
    if (string.Equals(transport, "Body", StringComparison.OrdinalIgnoreCase))
    {
        options.RefreshTokenTransport = RefreshTokenTransport.Body;
    }
    else if (!string.IsNullOrWhiteSpace(transport)
        && !string.Equals(transport, "Cookie", StringComparison.OrdinalIgnoreCase))
    {
        throw new InvalidOperationException("AE_JWT_REFRESH_TRANSPORT must be Cookie or Body.");
    }

    var absolute = configuration["AE_JWT_ABSOLUTE_LIFETIME"];
    if (string.IsNullOrWhiteSpace(absolute))
    {
        return;
    }

    if (!TimeSpan.TryParse(absolute, System.Globalization.CultureInfo.InvariantCulture, out var lifetime)
        || lifetime <= TimeSpan.Zero)
    {
        throw new InvalidOperationException(
            "AE_JWT_ABSOLUTE_LIFETIME must be a positive TimeSpan, for example 00:00:03.");
    }

    options.AbsoluteLifetime = lifetime;
}

static void ConfigureOpenTelemetry(WebApplicationBuilder builder)
{
    var endpoint = Environment.GetEnvironmentVariable("OTEL_EXPORTER_OTLP_ENDPOINT");
    if (string.IsNullOrWhiteSpace(endpoint))
    {
        return;
    }

    var serviceName = Environment.GetEnvironmentVariable("OTEL_SERVICE_NAME");
    if (string.IsNullOrWhiteSpace(serviceName))
    {
        serviceName = "authendpoints-demo";
    }

    builder.Services.AddOpenTelemetry()
        .ConfigureResource(resource => resource.AddService(serviceName))
        .WithTracing(tracing => tracing
            .AddAspNetCoreInstrumentation()
            .AddHttpClientInstrumentation()
            .AddEntityFrameworkCoreInstrumentation()
            .AddOtlpExporter());
}

static void ConfigureEmailCode(EmailCodeOptions options, bool allowSignUp, string? magicLinkUri)
{
    options.AllowSignUp = allowSignUp;
    if (!string.IsNullOrWhiteSpace(magicLinkUri))
    {
        options.MagicLink.Enabled = true;
        options.MagicLink.LinkUri = magicLinkUri;
    }
}

static bool IsTruthy(string? value) =>
    string.Equals(value, "true", StringComparison.OrdinalIgnoreCase)
    || string.Equals(value, "1", StringComparison.OrdinalIgnoreCase);

static void ApplyEmailConfirmation(
    AuthEndpointsOptions options,
    string? redirectUri,
    IReadOnlyList<string> allowedOrigins)
{
    if (!string.IsNullOrWhiteSpace(redirectUri))
    {
        options.EmailConfirmation.ConfirmEmailRedirectUri = redirectUri;
    }

    if (allowedOrigins.Count > 0)
    {
        options.EmailConfirmation.AllowedRedirectOrigins = allowedOrigins.ToList();
    }
}

static List<string> SplitCommaSeparated(string? value)
{
    if (string.IsNullOrWhiteSpace(value))
    {
        return [];
    }

    return [.. value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
}

static void ConfigureTestIdentity(IdentityOptions options, bool requireConfirmedAccount)
{
    options.SignIn.RequireConfirmedAccount = requireConfirmedAccount;
    options.Stores.SchemaVersion = IdentitySchemaVersions.Version3;
    options.Password.RequireDigit = false;
    options.Password.RequireLowercase = false;
    options.Password.RequireUppercase = false;
    options.Password.RequireNonAlphanumeric = false;
    options.Password.RequiredLength = 6;
}

static void MapTestOnlyEndpoints(WebApplication app)
{
    app.MapPost("/test/csrf", () => Results.Ok()).RequireAntiforgery();

    app.MapGet("/test/csrfToken", (IAntiforgery antiforgery, HttpContext context) =>
        Results.Ok(new { csrfToken = antiforgery.GetAndStoreTokens(context).RequestToken }));

    app.MapGet("/test/reauth", () => Results.Ok()).RequireReauth();

    var testAuthSchemes =
        $"{JwtBearerDefaults.AuthenticationScheme},{IdentityConstants.BearerScheme},{IdentityConstants.ApplicationScheme}";

    app.MapPost("/test/csrf-auth", () => Results.Ok())
        .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = testAuthSchemes })
        .RequireAntiforgery();

    // Token always required, even for an Authorization: Bearer caller.
    app.MapPost("/test/csrf-auth-strict", () => Results.Ok())
        .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = testAuthSchemes })
        .RequireAntiforgery(allowBearer: false);

    // The RFC 8176 amr values on the caller's sign-in (cookie or Identity bearer).
    app.MapGet("/test/amr", (ClaimsPrincipal user) => Results.Ok(user.FindAll("amr").Select(claim => claim.Value).ToArray()))
        .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = testAuthSchemes });

    var strictGroup = app.MapGroup("/test/csrf-strict-group")
        .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = testAuthSchemes })
        .RequireAntiforgery(allowBearer: false);
    strictGroup.MapPost("/", () => Results.Ok());

    app.MapGet("/test/mailbox", (CapturingEmailSender mailbox) => Results.Ok(mailbox.Snapshot()));

    app.MapPost("/test/external-cookie", async (TestExternalCookie body, HttpContext http) =>
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, body.Key) };
        if (!string.IsNullOrEmpty(body.Email))
        {
            claims.Add(new Claim(ClaimTypes.Email, body.Email));
        }

        if (body.Verified)
        {
            claims.Add(new Claim(ExternalEmailClaims.EmailVerifiedClaimType, "true"));
        }

        var identity = new ClaimsIdentity(claims, IdentityConstants.ExternalScheme);
        var properties = new AuthenticationProperties();
        properties.Items["LoginProvider"] = body.Provider;
        await http.SignInAsync(IdentityConstants.ExternalScheme, new ClaimsPrincipal(identity), properties);
        return Results.NoContent();
    });

    app.MapPost("/test/webauthn/attestation", (
        TestWebAuthnRequest body,
        HttpContext context,
        SoftwareWebAuthnAuthenticator authenticator) =>
    {
        var origin = ResolveOrigin(body.Origin, context);
        var credentialJson = authenticator.CreateAttestation(body.OptionsJson, origin);
        return Results.Ok(new { credentialJson });
    });

    app.MapPost("/test/webauthn/assertion", (
        TestWebAuthnRequest body,
        HttpContext context,
        SoftwareWebAuthnAuthenticator authenticator) =>
    {
        var origin = ResolveOrigin(body.Origin, context);
        var credentialJson = authenticator.CreateAssertion(body.OptionsJson, origin, body.CredentialId, body.UserVerified ?? true);
        return Results.Ok(new { credentialJson });
    });
}

static string ResolveOrigin(string? origin, HttpContext context) =>
    string.IsNullOrWhiteSpace(origin)
        ? $"{context.Request.Scheme}://{context.Request.Host}"
        : origin;

internal sealed record TestWebAuthnRequest(string OptionsJson, string? Origin, string? CredentialId, bool? UserVerified = null);

internal sealed record TestExternalCookie(string Provider, string Key, string? Email, bool Verified);

public partial class Program;
