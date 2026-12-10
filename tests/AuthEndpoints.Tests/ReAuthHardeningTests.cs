using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using AuthEndpoints.EmailCode;
using AuthEndpoints.ReAuth;
using AuthEndpoints.SignIn;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Tests;

public class ReAuthHardeningTests : IDisposable
{
    private readonly List<IDisposable> _factories = [];

    public void Dispose()
    {
        foreach (var factory in _factories)
        {
            factory.Dispose();
        }
    }

    // ---- Lockout when the proof is used ----

    [Fact]
    public async Task Proof_IsRefused_OnceTheAccountIsLockedOut()
    {
        var factory = Track(new TestWebApplicationFactory());
        var email = $"harden-lock-{Guid.NewGuid():N}@test.local";
        var user = await TestHelpers.SeedUserAsync(factory, email);
        using var client = TestHelpers.CreateClientWithCookies(factory);
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword);
        await TestHelpers.ConfirmIdentityAsync(client, new { password = TestHelpers.DefaultPassword });
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/test/reauth")).StatusCode);

        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var tracked = (await userManager.FindByIdAsync(user.Id))!;
            var stamp = await userManager.GetSecurityStampAsync(tracked);
            await userManager.SetLockoutEnabledAsync(tracked, true);
            await userManager.SetLockoutEndDateAsync(tracked, DateTimeOffset.UtcNow.AddMinutes(5));
            // Lockout does not rotate the stamp, so only the lockout check stops the proof.
            Assert.Equal(stamp, await userManager.GetSecurityStampAsync(tracked));
        }

        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/test/reauth")).StatusCode);
    }

    [Fact]
    public void SameSession_ComparesActiveSessionIds()
    {
        static ClaimsPrincipal With(string? sid) => new(new ClaimsIdentity(
            sid is null ? [] : [new Claim("ae_sid", sid)], "test"));

        Assert.True(ReauthenticatedHandler.SameSession(With(null), With(null)));
        Assert.True(ReauthenticatedHandler.SameSession(With("a"), With("a")));
        Assert.False(ReauthenticatedHandler.SameSession(With("a"), With("b")));
        Assert.False(ReauthenticatedHandler.SameSession(With("a"), With(null)));
        Assert.False(ReauthenticatedHandler.SameSession(With(null), With("a")));
    }

    // ---- Cache-Control: no-store ----

    [Fact]
    public async Task ConfirmIdentity_IsNotStored_ForCookieAndBearerCallers()
    {
        var factory = Track(new TestWebApplicationFactory());
        var email = $"harden-cache-{Guid.NewGuid():N}@test.local";
        await TestHelpers.SeedUserAsync(factory, email);

        using var cookie = TestHelpers.CreateClientWithCookies(factory);
        await TestHelpers.LoginCookieAsync(cookie, email, TestHelpers.DefaultPassword);
        var ok = await TestHelpers.PostWithCsrfAsync(cookie, "/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword });
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.True(ok.Headers.CacheControl?.NoStore);
        var wrong = await TestHelpers.PostWithCsrfAsync(cookie, "/identity/confirmIdentity", new { password = "WrongPass1!" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.True(wrong.Headers.CacheControl?.NoStore);

        using var bearer = factory.CreateClient();
        var (accessToken, _) = await TestHelpers.LoginBearerAsync(bearer, email, TestHelpers.DefaultPassword);
        TestHelpers.SetBearer(bearer, accessToken);
        var bearerOk = await bearer.PostAsJsonAsync("/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword });
        Assert.Equal(HttpStatusCode.OK, bearerOk.StatusCode);
        Assert.True(bearerOk.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task EmailCodeSends_AreNotStored()
    {
        var factory = EmailCodeHost();
        var email = $"harden-send-{Guid.NewGuid():N}@test.local";
        await SeedPasswordlessAsync(factory, email);
        using var client = TestHelpers.CreateClientWithCookies(factory);

        var signInSend = await client.PostAsJsonAsync("/identity/emailCode/send", new { email });
        Assert.Equal(HttpStatusCode.OK, signInSend.StatusCode);
        Assert.True(signInSend.Headers.CacheControl?.NoStore);

        await SignInWithEmailCodeAsync(factory, client, email);
        var reauthSend = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/emailCode/send", null);
        Assert.Equal(HttpStatusCode.OK, reauthSend.StatusCode);
        Assert.True(reauthSend.Headers.CacheControl?.NoStore);
    }

    // ---- amr on the session and on the proof ----

    [Fact]
    public async Task PasswordSession_HasPwd_AndTheProofHasItsOwnAmr()
    {
        var factory = Track(new TestWebApplicationFactory());
        var email = $"harden-amr-pwd-{Guid.NewGuid():N}@test.local";
        var user = await TestHelpers.SeedUserAsync(factory, email, twoFactorEnabled: true);
        using var client = TestHelpers.CreateClientWithCookies(factory);
        await TestHelpers.LoginCookieAsync(
            client, email, TestHelpers.DefaultPassword, await TestHelpers.GenerateAuthenticatorCodeAsync(factory, user));
        Assert.Equal(["mfa"], await AmrAsync(client));

        var token = await TestHelpers.ConfirmIdentityAsync(client, new { password = TestHelpers.DefaultPassword });
        Assert.Equal(["pwd"], ProofAmr(factory, token));

        token = await TestHelpers.ConfirmIdentityAsync(
            client, new { twoFactorCode = await TestHelpers.GenerateAuthenticatorCodeAsync(factory, user) });
        Assert.Equal(["otp"], ProofAmr(factory, token));
    }

    [Theory]
    [InlineData("required", false, new[] { "pop", "mfa" })]
    [InlineData("preferred", false, new[] { "pop" })]
    [InlineData("preferred", true, new[] { "pop", "mfa" })]
    [InlineData("required", true, new[] { "pop", "mfa" })]
    public void PasskeyAmr_AddsMfa_AfterATwoFactorCode(string requirement, bool usedTwoFactor, string[] expected)
    {
        var context = new SignInCompletionContext { Method = SignInMethod.Passkey, UsedTwoFactor = usedTwoFactor };
        var options = Options.Create(new IdentityPasskeyOptions { UserVerificationRequirement = requirement });
        Assert.Equal(expected, AuthenticationMethodReferences.For(context, options).Select(c => c.Value));
    }

    [Theory]
    [InlineData("required", new[] { "pop", "mfa" })]
    [InlineData("preferred", new[] { "pop" })]
    public async Task PasskeySession_IsPop_AndMfaOnlyWhenUserVerificationIsRequired(string requirement, string[] expected)
    {
        var root = Track(new TestWebApplicationFactory());
        var factory = root.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.Configure<IdentityPasskeyOptions>(o => o.UserVerificationRequirement = requirement)));
        var email = $"harden-amr-pk-{Guid.NewGuid():N}@test.local";
        using var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var options = await TestHelpers.PostWithCsrfAsync(client, "/account/passkeys/register/options", new { email });
        var register = await TestHelpers.PostWithCsrfAsync(
            client,
            "/account/passkeys/register?useCookies=true",
            new { email, credentialJson = authenticator.CreateAttestation(await options.Content.ReadAsStringAsync(), origin) });
        Assert.True(register.StatusCode == HttpStatusCode.OK, await register.Content.ReadAsStringAsync());

        Assert.Equal(expected, await AmrAsync(client));

        var stepUp = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/passkeyOptions", new { });
        var token = await TestHelpers.ConfirmIdentityAsync(
            client,
            new { credentialJson = authenticator.CreateAssertion(await stepUp.Content.ReadAsStringAsync(), origin) });
        Assert.Equal(expected, ProofAmr(factory, token));
    }

    [Fact]
    public async Task EmailCodeSession_IsOtp()
    {
        var factory = EmailCodeHost();
        var email = $"harden-amr-code-{Guid.NewGuid():N}@test.local";
        await SeedPasswordlessAsync(factory, email);
        using var client = TestHelpers.CreateClientWithCookies(factory);

        await SignInWithEmailCodeAsync(factory, client, email);

        Assert.Equal(["otp"], await AmrAsync(client));
    }

    [Fact]
    public async Task StampRefresh_KeepsAmr()
    {
        var options = new SecurityStampValidatorOptions();
        new KeepAuthenticationMethodsOnRefresh().PostConfigure(null, options);
        var current = new ClaimsPrincipal(new ClaimsIdentity([new Claim("amr", "pop"), new Claim("amr", "mfa")], "test"));
        var rebuilt = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "1")], "test"));
        var context = new SecurityStampRefreshingPrincipalContext
        {
            CurrentPrincipal = current,
            NewPrincipal = rebuilt,
        };

        await options.OnRefreshingPrincipal!(context);

        Assert.Equal(["pop", "mfa"], rebuilt.FindAll("amr").Select(c => c.Value));
    }

    // ---- Helpers ----

    private T Track<T>(T factory)
        where T : IDisposable
    {
        _factories.Add(factory);
        return factory;
    }

    private WebApplicationFactory<Program> EmailCodeHost()
    {
        var root = Track(new TestWebApplicationFactory());
        return root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AE_EMAIL_CODE", "true");
            builder.ConfigureAppConfiguration((_, config) =>
                config.AddInMemoryCollection(new Dictionary<string, string?> { ["AE_EMAIL_CODE"] = "true" }));
        });
    }

    private static async Task SeedPasswordlessAsync(WebApplicationFactory<Program> factory, string email)
    {
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var created = await userManager.CreateAsync(new TestAppUser { UserName = email, Email = email, EmailConfirmed = true });
        Assert.True(created.Succeeded);
    }

    private static async Task SignInWithEmailCodeAsync(WebApplicationFactory<Program> factory, HttpClient client, string email)
    {
        var sent = await client.PostAsJsonAsync("/identity/emailCode/send", new { email });
        Assert.Equal(HttpStatusCode.OK, sent.StatusCode);
        var code = factory.Services.GetRequiredService<CapturingEmailSender>().Snapshot()
            .Last(mail => mail.Email == email && mail.Purpose == EmailCodePurpose.SignIn).Body;
        var verify = await client.PostAsJsonAsync("/identity/emailCode/verify?useSessionCookies=true", new { email, code });
        Assert.True(verify.StatusCode == HttpStatusCode.OK, await verify.Content.ReadAsStringAsync());
    }

    private static async Task<string[]> AmrAsync(HttpClient client)
    {
        var response = await client.GetAsync("/test/amr");
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, body);
        return JsonSerializer.Deserialize<string[]>(body)!;
    }

    private static string[] ProofAmr(WebApplicationFactory<Program> factory, string reauthToken)
    {
        var principal = factory.Services.GetRequiredService<ReAuthTokenService>().Unprotect(reauthToken);
        Assert.NotNull(principal);
        return principal.FindAll("amr").Select(c => c.Value).ToArray();
    }
}
