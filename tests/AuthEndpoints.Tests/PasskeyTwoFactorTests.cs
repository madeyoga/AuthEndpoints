using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthEndpoints.Identity;
using AuthEndpoints.Passkey;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthEndpoints.Tests;

/// <summary>
/// <c>AuthEndpointsPasskeyOptions.SkipTwoFactor</c>: passkey sign-in with two-factor authentication, the pending-2FA
/// ticket, and the startup warning for a lowered user-verification requirement.
/// </summary>
public class PasskeyTwoFactorTests
{
    private const string LoginPath = "/auth/passkeys/login";
    private const string CsrfPath = "/test/csrfToken";
    private const string RememberCookie = "Identity.TwoFactorRememberMe";
    private const string ApplicationCookie = ".AspNetCore.Identity.Application";

    public static TheoryData<string, bool> Sessions() => new()
    {
        { "cookie", true },
        { "cookie", false },
        { "bearer", true },
        { "bearer", false },
        { "jwt", true },
        { "jwt", false },
    };

    [Theory]
    [MemberData(nameof(Sessions))]
    public async Task Matrix_SkipTwoFactor_ByTwoFactorState(string session, bool skipTwoFactor)
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, session, skipTwoFactor);
        var withTwoFactor = await RegisterPasskeyUserAsync(factory);
        var withoutTwoFactor = await RegisterPasskeyUserAsync(factory);
        var key = await EnableTwoFactorAsync(factory, withTwoFactor.Email);

        // 2FA off: signed in, whatever SkipTwoFactor is.
        using (var client = TestHelpers.CreateClientWithCookies(factory))
        {
            var login = await AssertPasskeyAsync(factory, client, withoutTwoFactor);
            await AssertSignedInAsync(session, login);
        }

        using (var client = TestHelpers.CreateClientWithCookies(factory))
        {
            var login = await AssertPasskeyAsync(factory, client, withTwoFactor);
            if (skipTwoFactor)
            {
                // Default: the passkey is enough.
                await AssertSignedInAsync(session, login);
                return;
            }

            var ticket = await AssertRequiresTwoFactorAsync(login, expectRequiresTwoFactorExtension: session == "jwt");
            AssertNoSession(session, login);

            var second = await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) });
            await AssertSignedInAsync(session, second);
        }
    }

    [Theory]
    [InlineData("cookie")]
    [InlineData("bearer")]
    [InlineData("jwt")]
    public async Task RecoveryCode_CompletesSignIn_AndIsSpent(string session)
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, session, skipTwoFactor: false);
        var user = await RegisterPasskeyUserAsync(factory);
        await EnableTwoFactorAsync(factory, user.Email);
        var recoveryCode = await GenerateRecoveryCodeAsync(factory, user.Email);

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var ticket = await AssertRequiresTwoFactorAsync(
            await AssertPasskeyAsync(factory, client, user),
            expectRequiresTwoFactorExtension: session == "jwt");

        var signIn = await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorRecoveryCode = recoveryCode });
        await AssertSignedInAsync(session, signIn);
        // Password sign-in does not remember the browser after a recovery code. Neither does the passkey step.
        Assert.DoesNotContain(RememberCookie, SetCookies(signIn), StringComparison.Ordinal);

        // The ticket is not single-use, but the recovery code is.
        var replay = await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorRecoveryCode = recoveryCode });
        await AssertInvalidCredentialsAsync(replay);
    }

    [Fact]
    public async Task WrongCodes_CountTowardLockout_RightCodeResets_LockedOutIsRefused()
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, "bearer", skipTwoFactor: false);
        var user = await RegisterPasskeyUserAsync(factory);
        var key = await EnableTwoFactorAsync(factory, user.Email);

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var ticket = await AssertRequiresTwoFactorAsync(await AssertPasskeyAsync(factory, client, user), false);

        await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = "000000x" }));
        await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorRecoveryCode = "not-a-code" }));
        Assert.Equal(2, await AccessFailedCountAsync(factory, user.Email));

        // A right code resets the count and signs in.
        var signIn = await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) });
        await AssertSignedInAsync("bearer", signIn);
        Assert.Equal(0, await AccessFailedCountAsync(factory, user.Email));

        // Five wrong codes lock the account (Identity's default MaxFailedAccessAttempts).
        for (var i = 0; i < 5; i++)
        {
            await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = "000000x" }));
        }

        Assert.True(await IsLockedOutAsync(factory, user.Email));

        // Locked out: the right code is refused before it is checked, and is not counted.
        await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) }));
        Assert.True(await IsLockedOutAsync(factory, user.Email));

        // A locked-out account gets no ticket: the assertion is refused like password sign-in.
        var assertion = await AssertPasskeyAsync(factory, client, user);
        await AssertInvalidCredentialsAsync(assertion);
    }

    [Fact]
    public async Task ExpiredTamperedAndStampChangedTickets_AreRefused()
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, "bearer", skipTwoFactor: false);
        var user = await RegisterPasskeyUserAsync(factory);
        var key = await EnableTwoFactorAsync(factory, user.Email);

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var ticket = await AssertRequiresTwoFactorAsync(await AssertPasskeyAsync(factory, client, user), false);

        // Tampered: one character changed.
        var tampered = (ticket[^2] == 'A' ? ticket[..^2] + "B" : ticket[..^2] + "A") + ticket[^1];
        await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = tampered, twoFactorCode = TotpHelper.GenerateCode(key) }));
        await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = "not-a-ticket", twoFactorCode = TotpHelper.GenerateCode(key) }));

        // Expired: same user and stamp, five minutes and one second ago.
        string expired;
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var stored = (await userManager.FindByEmailAsync(user.Email))!;
            var tickets = scope.ServiceProvider.GetRequiredService<PasskeyTwoFactorTickets>();
            expired = tickets.Create<TestAppUser>(
                stored.Id,
                await userManager.GetSecurityStampAsync(stored),
                useCookies: null,
                useSessionCookies: null,
                DateTimeOffset.UtcNow.AddSeconds(-1));
        }

        await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = expired, twoFactorCode = TotpHelper.GenerateCode(key) }));

        // A security-stamp change voids the ticket.
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var stored = (await userManager.FindByEmailAsync(user.Email))!;
            Assert.True((await userManager.UpdateSecurityStampAsync(stored)).Succeeded);
        }

        await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) }));

        // None of those reached the code check, so none counted toward lockout.
        Assert.Equal(0, await AccessFailedCountAsync(factory, user.Email));
    }

    [Fact]
    public async Task Ticket_IsNotSingleUse_UntilItExpiresOrTheStampChanges()
    {
        // Documented behaviour: like a password resent with a code, the ticket works with any valid code until it
        // expires or the security stamp changes. Each use still needs a valid second factor.
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, "bearer", skipTwoFactor: false);
        var user = await RegisterPasskeyUserAsync(factory);
        var key = await EnableTwoFactorAsync(factory, user.Email);

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var ticket = await AssertRequiresTwoFactorAsync(await AssertPasskeyAsync(factory, client, user), false);
        await AssertSignedInAsync("bearer", await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) }));
        await AssertSignedInAsync("bearer", await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) }));
        await AssertInvalidCredentialsAsync(await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = "000000x" }));
    }

    [Fact]
    public async Task TicketStep_AddsMfaToAmr_EvenWithPreferredUserVerification()
    {
        // With user verification "preferred" a passkey alone is amr [pop]; the two-factor step adds mfa.
        // The compose host (Identity bearer on /account, application cookie with useCookies) maps /test/amr.
        await using var root = new TestWebApplicationFactory();
        using var factory = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AE_PASSKEY_SKIP_TWO_FACTOR", "false");
            builder.UseSetting("AE_PASSKEY_USER_VERIFICATION", "preferred");
        });
        var user = await RegisterPasskeyUserAsync(factory, "/account/passkeys");
        var key = await EnableTwoFactorAsync(factory, user.Email);

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var ticket = await AssertRequiresTwoFactorAsync(
            await AssertPasskeyAsync(factory, client, user, query: "?useCookies=true", prefix: "/account/passkeys"),
            expectRequiresTwoFactorExtension: false);
        var signIn = await PostLoginAsync(
            client,
            new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) },
            "/account/passkeys/login");
        Assert.True(signIn.IsSuccessStatusCode, await signIn.Content.ReadAsStringAsync());

        var amr = await client.GetFromJsonAsync<string[]>("/test/amr") ?? [];
        Assert.Equal(["pop", "mfa"], amr);
    }

    [Fact]
    public async Task Ticket_IsBoundToItsUserType()
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, "bearer", skipTwoFactor: false);
        var tickets = factory.Services.GetRequiredService<PasskeyTwoFactorTickets>();
        var ticket = tickets.Create<TestAppUser>("5", "stamp", useCookies: null, useSessionCookies: null);

        Assert.NotNull(tickets.Read<TestAppUser>(ticket));
        Assert.Null(tickets.Read<IdentityUser>(ticket));
    }

    [Theory]
    [InlineData("cookie", "?useSessionCookies=false")]
    [InlineData("bearer", "?useCookies=true")]
    public async Task RememberedBrowser_IsNotAsked(string session, string persistentQuery)
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, session, skipTwoFactor: false);
        var user = await RegisterPasskeyUserAsync(factory);
        var key = await EnableTwoFactorAsync(factory, user.Email);

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var ticket = await AssertRequiresTwoFactorAsync(
            await AssertPasskeyAsync(factory, client, user, persistentQuery),
            expectRequiresTwoFactorExtension: false);

        // The session options come from the ticket, as password sign-in sets the remember cookie for a persistent
        // application cookie after an authenticator code.
        var signIn = await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) });
        await AssertSignedInAsync("cookie", signIn);
        Assert.Contains(RememberCookie, SetCookies(signIn), StringComparison.Ordinal);

        // The remembered browser signs in with the passkey alone.
        var again = await AssertPasskeyAsync(factory, client, user, persistentQuery);
        await AssertSignedInAsync("cookie", again);

        // A bearer-token sign-in does not read the remember cookie, as for password sign-in.
        if (session == "bearer")
        {
            var token = await AssertPasskeyAsync(factory, client, user);
            await AssertRequiresTwoFactorAsync(token, expectRequiresTwoFactorExtension: false);
        }
    }

    [Fact]
    public async Task SessionCookie_DoesNotRememberTheBrowser()
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, "cookie", skipTwoFactor: false);
        var user = await RegisterPasskeyUserAsync(factory);
        var key = await EnableTwoFactorAsync(factory, user.Email);

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var ticket = await AssertRequiresTwoFactorAsync(await AssertPasskeyAsync(factory, client, user), false);
        var signIn = await PostLoginAsync(client, new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) });
        await AssertSignedInAsync("cookie", signIn);
        Assert.DoesNotContain(RememberCookie, SetCookies(signIn), StringComparison.Ordinal);
    }

    [Fact]
    public async Task MalformedBodies_Are400()
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, "bearer", skipTwoFactor: false);
        using var client = TestHelpers.CreateClientWithCookies(factory);

        var both = await PostLoginAsync(client, new { credentialJson = "{}", twoFactorTicket = "t", twoFactorCode = "123456" });
        await AssertBadRequestAsync(both, PasskeyTwoFactorSignIn.CredentialAndTicketDetail);

        var ticketOnly = await PostLoginAsync(client, new { twoFactorTicket = "t" });
        await AssertBadRequestAsync(ticketOnly, PasskeyTwoFactorSignIn.TicketWithoutCodeDetail);

        var codeOnly = await PostLoginAsync(client, new { twoFactorCode = "123456" });
        await AssertBadRequestAsync(codeOnly, PasskeyTwoFactorSignIn.CodeWithoutTicketDetail);

        var credentialAndCode = await PostLoginAsync(client, new { credentialJson = "{}", twoFactorCode = "123456" });
        await AssertBadRequestAsync(credentialAndCode, PasskeyTwoFactorSignIn.CodeWithoutTicketDetail);

        var bothCodes = await PostLoginAsync(client, new { twoFactorTicket = "t", twoFactorCode = "123456", twoFactorRecoveryCode = "r" });
        await AssertBadRequestAsync(bothCodes, PasskeyTwoFactorSignIn.BothCodesDetail);

        // Unchanged: no credential at all.
        var empty = await PostLoginAsync(client, new { });
        Assert.Equal(HttpStatusCode.BadRequest, empty.StatusCode);
        Assert.Contains("No credential was submitted by the browser.", await empty.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ComposedHost_ConfigureOptions_AsksForTwoFactor()
    {
        // The compose host maps passkeys on /account with no session (Identity bearer) and sets
        // AuthEndpointsPasskeyOptions with Configure, as a host without the builder does.
        await using var root = new TestWebApplicationFactory();
        using var factory = root.WithWebHostBuilder(builder =>
            builder.UseSetting("AE_PASSKEY_SKIP_TWO_FACTOR", "false"));
        var user = await RegisterPasskeyUserAsync(factory, "/account/passkeys");
        var key = await EnableTwoFactorAsync(factory, user.Email);

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var ticket = await AssertRequiresTwoFactorAsync(
            await AssertPasskeyAsync(factory, client, user, prefix: "/account/passkeys"),
            expectRequiresTwoFactorExtension: false);
        var signIn = await PostLoginAsync(
            client,
            new { twoFactorTicket = ticket, twoFactorCode = TotpHelper.GenerateCode(key) },
            "/account/passkeys/login");
        await AssertSignedInAsync("bearer", signIn);
    }

    [Fact]
    public async Task PasskeyRegister_IsUnchanged_WhenSkipTwoFactorIsFalse()
    {
        // A passwordless register creates the account, which has no second factor yet, so it signs in as before.
        await using var root = new TestWebApplicationFactory();
        using var factory = Host(root, "bearer", skipTwoFactor: false);
        var user = await RegisterPasskeyUserAsync(factory);
        using var register = JsonDocument.Parse(user.RegisterBody);
        Assert.False(string.IsNullOrEmpty(TestHelpers.TryGetString(register.RootElement, "accessToken", "AccessToken")));
    }

    [Fact]
    public void Options_DefaultToSkip_AndBuilderForwardsFalse()
    {
        Assert.True(new AuthEndpointsPasskeyOptions().SkipTwoFactor);
        Assert.True(new PasskeyFeatureOptions().SkipTwoFactor);

        using var defaults = BuildPasskeyApp(passkeys => { }, configure: null, mapCount: 0, out _);
        Assert.True(defaults.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<AuthEndpointsPasskeyOptions>>().Value.SkipTwoFactor);

        using var strict = BuildPasskeyApp(passkeys => passkeys.SkipTwoFactor = false, configure: null, mapCount: 0, out _);
        Assert.False(strict.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<AuthEndpointsPasskeyOptions>>().Value.SkipTwoFactor);
    }

    [Theory]
    [InlineData("preferred", true, true)]
    [InlineData("discouraged", true, true)]
    [InlineData(null, true, true)]
    [InlineData("required", true, false)]
    [InlineData("REQUIRED", true, false)]
    [InlineData("preferred", false, false)]
    [InlineData(null, false, false)]
    public void StartupWarning_WhenPasskeysSkipTwoFactorWithoutRequiredUserVerification(
        string? userVerification,
        bool skipTwoFactor,
        bool expectWarning)
    {
        using var app = BuildPasskeyApp(
            passkeys => passkeys.SkipTwoFactor = skipTwoFactor,
            services => services.Configure<IdentityPasskeyOptions>(o => o.UserVerificationRequirement = userVerification),
            mapCount: 2,
            out var log);

        var warnings = log.Messages.Where(m => m.Contains("UserVerificationRequirement", StringComparison.Ordinal)).ToList();
        if (!expectWarning)
        {
            Assert.Empty(warnings);
            return;
        }

        // Two prefixes map passkey sign-in; the warning is logged once.
        var warning = Assert.Single(warnings);
        Assert.Contains("SkipTwoFactor is true", warning, StringComparison.Ordinal);
        Assert.Contains($"'{userVerification ?? "(null)"}'", warning, StringComparison.Ordinal);
    }

    [Fact]
    public void StartupWarning_NotLoggedForIdentityDefault()
    {
        using var app = BuildPasskeyApp(passkeys => { }, configure: null, mapCount: 1, out var log);
        Assert.Equal(
            PasskeyUserVerificationWarning.Required,
            app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<IdentityPasskeyOptions>>().Value.UserVerificationRequirement);
        Assert.DoesNotContain(log.Messages, m => m.Contains("UserVerificationRequirement", StringComparison.Ordinal));
    }

    [Fact]
    public void StartupWarning_NotLoggedWithoutPasskeySignIn()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        var log = new WarningLog();
        builder.Logging.AddProvider(log);
        builder.Services.AddDbContext<TestDbContext>(o => o.UseInMemoryDatabase("PasskeyUvNoSignIn_" + Guid.NewGuid().ToString("N")));
        builder.Services.AddAuthEndpoints<TestAppUser>().AddEntityFrameworkStores<TestDbContext>().AddPassword();
        builder.Services.AddTransient<IEmailSender<TestAppUser>, TestEmailSender>();
        builder.Services.Configure<IdentityPasskeyOptions>(o => o.UserVerificationRequirement = "preferred");
        using var app = builder.Build();
        app.UseAuthEndpoints();
        app.MapAuthEndpoints<TestAppUser>("/auth", AuthEndpointsSession.Cookie);
        Assert.DoesNotContain(log.Messages, m => m.Contains("UserVerificationRequirement", StringComparison.Ordinal));
    }

    private static WebApplication BuildPasskeyApp(
        Action<PasskeyFeatureOptions> passkeys,
        Action<IServiceCollection>? configure,
        int mapCount,
        out WarningLog log)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        log = new WarningLog();
        builder.Logging.AddProvider(log);
        builder.Services.AddDbContext<TestDbContext>(o => o.UseInMemoryDatabase("PasskeyUv_" + Guid.NewGuid().ToString("N")));
        builder.Services.AddAuthEndpoints<TestAppUser>().AddEntityFrameworkStores<TestDbContext>()
            .AddPassword()
            .AddPasskeys(options =>
            {
                options.ServerDomain = "localhost";
                passkeys(options);
            });
        builder.Services.AddTransient<IEmailSender<TestAppUser>, TestEmailSender>();
        configure?.Invoke(builder.Services);

        var app = builder.Build();
        if (mapCount > 0)
        {
            app.UseAuthEndpoints();
        }

        for (var i = 0; i < mapCount; i++)
        {
            app.MapAuthEndpoints<TestAppUser>($"/auth{i}", AuthEndpointsSession.Cookie);
        }

        return app;
    }

    private static WebApplicationFactory<Program> Host(TestWebApplicationFactory root, string session, bool skipTwoFactor)
    {
        return root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AE_HOST_MODE", "builder-" + session);
            builder.UseSetting("AE_REQUIRE_CONFIRMED_ACCOUNT", "false");
            builder.UseSetting("AE_PASSKEY_SKIP_TWO_FACTOR", skipTwoFactor ? "true" : "false");
        });
    }

    private sealed record PasskeyUser(string Email, string CredentialId, string RegisterBody);

    private static async Task<PasskeyUser> RegisterPasskeyUserAsync(
        WebApplicationFactory<Program> factory,
        string prefix = "/auth/passkeys")
    {
        using var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var email = $"pk-2fa-{Guid.NewGuid():N}@test.local";

        var options = await TestHelpers.PostWithCsrfAsync(client, $"{prefix}/register/options", new { email }, csrfPath: CsrfPath);
        var optionsBody = await options.Content.ReadAsStringAsync();
        Assert.True(options.StatusCode == HttpStatusCode.OK, optionsBody);

        var credentialJson = authenticator.CreateAttestation(optionsBody, origin);
        using var credential = JsonDocument.Parse(credentialJson);
        var credentialId = credential.RootElement.GetProperty("id").GetString()!;

        var register = await TestHelpers.PostWithCsrfAsync(client, $"{prefix}/register", new { email, credentialJson }, csrfPath: CsrfPath);
        var registerBody = await register.Content.ReadAsStringAsync();
        Assert.True(register.StatusCode == HttpStatusCode.OK, registerBody);
        return new PasskeyUser(email, credentialId, registerBody);
    }

    private static async Task<HttpResponseMessage> AssertPasskeyAsync(
        WebApplicationFactory<Program> factory,
        HttpClient client,
        PasskeyUser user,
        string query = "",
        string prefix = "/auth/passkeys")
    {
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var options = await TestHelpers.PostWithCsrfAsync(client, $"{prefix}/requestOptions", new { email = user.Email }, csrfPath: CsrfPath);
        var optionsBody = await options.Content.ReadAsStringAsync();
        Assert.True(options.StatusCode == HttpStatusCode.OK, optionsBody);

        var assertion = authenticator.CreateAssertion(optionsBody, origin, user.CredentialId);
        return await PostLoginAsync(client, new { credentialJson = assertion }, $"{prefix}/login{query}");
    }

    private static Task<HttpResponseMessage> PostLoginAsync(HttpClient client, object body, string path = LoginPath)
        => TestHelpers.PostWithCsrfAsync(client, path, body, csrfPath: CsrfPath);

    private static async Task<string> AssertRequiresTwoFactorAsync(HttpResponseMessage response, bool expectRequiresTwoFactorExtension)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, $"{(int)response.StatusCode} {body}");
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("RequiresTwoFactor", doc.RootElement.GetProperty("title").GetString());
        Assert.Equal("Two-factor authentication is required.", doc.RootElement.GetProperty("detail").GetString());
        Assert.Equal(
            expectRequiresTwoFactorExtension,
            doc.RootElement.TryGetProperty("requiresTwoFactor", out var flag) && flag.GetBoolean());
        var ticket = doc.RootElement.GetProperty("twoFactorTicket").GetString();
        Assert.False(string.IsNullOrEmpty(ticket));
        return ticket!;
    }

    private static async Task AssertSignedInAsync(string session, HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(
            response.StatusCode is HttpStatusCode.OK or HttpStatusCode.NoContent,
            $"{(int)response.StatusCode} {body}");
        if (session == "cookie")
        {
            Assert.Contains(ApplicationCookie, SetCookies(response), StringComparison.Ordinal);
            return;
        }

        using var doc = JsonDocument.Parse(body);
        Assert.False(string.IsNullOrEmpty(TestHelpers.TryGetString(doc.RootElement, "accessToken", "AccessToken")), body);
    }

    private static void AssertNoSession(string session, HttpResponseMessage response)
    {
        Assert.DoesNotContain(ApplicationCookie, SetCookies(response), StringComparison.Ordinal);
        Assert.DoesNotContain("AuthEndpoints.Jwt.RefreshToken", SetCookies(response), StringComparison.Ordinal);
    }

    private static async Task AssertInvalidCredentialsAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, $"{(int)response.StatusCode} {body}");
        Assert.Contains("Invalid credentials.", body, StringComparison.Ordinal);
        Assert.DoesNotContain("twoFactorTicket", body, StringComparison.Ordinal);
        Assert.DoesNotContain(ApplicationCookie, SetCookies(response), StringComparison.Ordinal);
    }

    private static async Task AssertBadRequestAsync(HttpResponseMessage response, string detail)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode} {body}");
        using var doc = JsonDocument.Parse(body);
        Assert.Equal(detail, doc.RootElement.GetProperty("detail").GetString());
    }

    private static async Task<string> EnableTwoFactorAsync(WebApplicationFactory<Program> factory, string email)
    {
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var user = (await userManager.FindByEmailAsync(email))!;
        Assert.True((await userManager.ResetAuthenticatorKeyAsync(user)).Succeeded);
        Assert.True((await userManager.SetTwoFactorEnabledAsync(user, true)).Succeeded);
        return (await userManager.GetAuthenticatorKeyAsync(user))!;
    }

    private static async Task<string> GenerateRecoveryCodeAsync(WebApplicationFactory<Program> factory, string email)
    {
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var user = (await userManager.FindByEmailAsync(email))!;
        return (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 1))!.Single();
    }

    private static async Task<int> AccessFailedCountAsync(WebApplicationFactory<Program> factory, string email)
    {
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        return await userManager.GetAccessFailedCountAsync((await userManager.FindByEmailAsync(email))!);
    }

    private static async Task<bool> IsLockedOutAsync(WebApplicationFactory<Program> factory, string email)
    {
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        return await userManager.IsLockedOutAsync((await userManager.FindByEmailAsync(email))!);
    }

    private static string SetCookies(HttpResponseMessage response)
        => response.Headers.TryGetValues("Set-Cookie", out var values) ? string.Join("\n", values) : string.Empty;

    private sealed class WarningLog : ILoggerProvider
    {
        public List<string> Messages { get; } = [];

        public ILogger CreateLogger(string categoryName) => new Logger(categoryName, Messages);

        public void Dispose()
        {
        }

        private sealed class Logger(string category, List<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) =>
                logLevel >= LogLevel.Warning && category == AuthEndpointsModules.LogCategory;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                if (IsEnabled(logLevel))
                {
                    lock (messages)
                    {
                        messages.Add(formatter(state, exception));
                    }
                }
            }
        }
    }
}
