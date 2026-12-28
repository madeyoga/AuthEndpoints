using System.Net;
using System.Text.Json;
using AuthEndpoints.EmailCode;
using AuthEndpoints.ReAuth;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Tests;

public class ReAuthProofPolicyTests : IDisposable
{
    private readonly List<IDisposable> _roots = [];

    public void Dispose()
    {
        foreach (var root in _roots)
        {
            root.Dispose();
        }
    }

    // ---- The rule table (issue #6), one place: ReAuthStepUpRules ----

    // (HasPassword, TwoFactorEnabled, RecoveryCodesLeft, PasskeyCount, EmailCodeReady) -> accepted proofs.
    private static readonly Dictionary<string, (ReAuthFactors Factors, string[] Accepted)> StrongestRows = new()
    {
        ["passkey + 2FA + password"] = (new(true, true, 3, 1, true), ["passkey", "twoFactorCode"]),
        ["2FA + password"] = (new(true, true, 3, 0, true), ["twoFactorCode"]),
        ["passkey + 2FA, no password"] = (new(false, true, 0, 2, true), ["passkey", "twoFactorCode"]),
        ["passkey + password, no 2FA"] = (new(true, false, 0, 1, true), ["passkey", "password+emailCode"]),
        ["passkey + password, no 2FA, no usable email"] = (new(true, false, 0, 1, false), ["passkey"]),
        ["passkey only"] = (new(false, false, 0, 1, true), ["passkey"]),
        ["password only"] = (new(true, false, 0, 0, true), ["password"]),
        ["nothing but a confirmed email"] = (new(false, false, 0, 0, true), ["emailCode"]),
        ["nothing"] = (new(false, false, 0, 0, false), []),
    };

    public static TheoryData<string> StrongestTable => new(StrongestRows.Keys);

    [Theory]
    [MemberData(nameof(StrongestTable))]
    public void StrongestAvailable_AcceptedProofs_FollowTheRuleTable(string account)
    {
        var (factors, expected) = StrongestRows[account];
        Assert.Equal(expected, Rules(ReAuthProofPolicy.StrongestAvailable).AcceptedProofs(factors));
    }

    [Fact]
    public void StrongestAvailable_WithoutFallbacks_DropsPasswordPlusEmailCode()
    {
        var rules = Rules(ReAuthProofPolicy.StrongestAvailable, allowFallbacks: false);
        var factors = new ReAuthFactors(true, false, 0, 1, true);

        Assert.Equal(["passkey"], rules.AcceptedProofs(factors));
        Assert.False(rules.AcceptsEmailCode(factors));
        Assert.Equal(ReAuthProofOutcome.NotAccepted, rules.Decide(factors, ReAuthProofKinds.Password | ReAuthProofKinds.EmailCode));
    }

    [Fact]
    public void AnyFactor_AcceptedProofs_ListEveryFactor_AndOnlySingleProofs()
    {
        var rules = Rules(ReAuthProofPolicy.AnyFactor);
        var all = new ReAuthFactors(true, true, 2, 1, true);

        Assert.Equal(["passkey", "twoFactorCode", "password", "twoFactorRecoveryCode"], rules.AcceptedProofs(all));
        Assert.Equal(["emailCode"], rules.AcceptedProofs(new ReAuthFactors(false, false, 0, 0, true)));
        Assert.Equal(ReAuthProofOutcome.Verify, rules.Decide(all, ReAuthProofKinds.Password));
        Assert.Equal(ReAuthProofOutcome.Verify, rules.Decide(all, ReAuthProofKinds.TwoFactorRecoveryCode));
        Assert.Equal(ReAuthProofOutcome.Malformed, rules.Decide(all, ReAuthProofKinds.Password | ReAuthProofKinds.EmailCode));
        Assert.Equal(ReAuthProofOutcome.Malformed, rules.Decide(all, ReAuthProofKinds.None));
        Assert.Equal(
            "Provide exactly one of Password, TwoFactorCode, TwoFactorRecoveryCode, CredentialJson, or EmailCode.",
            rules.MalformedMessage);
    }

    [Fact]
    public void StrongestAvailable_Decide_SortsBodiesIntoVerifyNotAcceptedAndMalformed()
    {
        var rules = Rules(ReAuthProofPolicy.StrongestAvailable);
        var twoFactor = new ReAuthFactors(true, true, 3, 0, true);
        var passkeyOnly = new ReAuthFactors(false, false, 0, 1, true);

        Assert.Equal(ReAuthProofOutcome.Verify, rules.Decide(twoFactor, ReAuthProofKinds.TwoFactorCode));
        Assert.Equal(ReAuthProofOutcome.NotAccepted, rules.Decide(twoFactor, ReAuthProofKinds.Password));
        Assert.Equal(ReAuthProofOutcome.NotAccepted, rules.Decide(twoFactor, ReAuthProofKinds.TwoFactorRecoveryCode));
        Assert.Equal(ReAuthProofOutcome.NotAccepted, rules.Decide(twoFactor, ReAuthProofKinds.EmailCode));
        // Passkey without user verification + email code needs a per-ceremony UV flag Identity 10 does not report.
        Assert.Equal(ReAuthProofOutcome.NotAccepted, rules.Decide(passkeyOnly, ReAuthProofKinds.Passkey | ReAuthProofKinds.EmailCode));
        Assert.False(rules.AcceptsEmailCode(passkeyOnly));
        Assert.Equal(ReAuthProofOutcome.Malformed, rules.Decide(twoFactor, ReAuthProofKinds.Password | ReAuthProofKinds.TwoFactorCode));
        Assert.Equal(ReAuthProofOutcome.Malformed, rules.Decide(twoFactor, ReAuthProofKinds.None));
    }

    // ---- HTTP: authMethods and confirmIdentity read the same rules ----

    [Fact]
    public async Task AnyFactor_IsTheDefault_PasswordStillConfirmsATwoFactorAccount()
    {
        using var factory = new TestWebApplicationFactory();
        var (client, _) = await SignInTwoFactorUserAsync(factory, "policy-any");

        var methods = await AcceptedProofsAsync(client);
        Assert.Equal(["twoFactorCode", "password", "twoFactorRecoveryCode"], methods);
        await TestHelpers.ConfirmIdentityAsync(client, new { password = TestHelpers.DefaultPassword });
    }

    [Fact]
    public async Task Strongest_TwoFactorAccount_RefusesPasswordAndRecoveryCode_WithoutCountingLockout()
    {
        using var factory = Host(ReAuthProofPolicy.StrongestAvailable);
        var (client, user) = await SignInTwoFactorUserAsync(factory, "policy-2fa");
        var codes = await TestHelpers.GenerateRecoveryCodesAsync(factory, user, 2);

        Assert.Equal(["twoFactorCode"], await AcceptedProofsAsync(client));

        for (var i = 0; i < 6; i++)
        {
            await AssertProofNotAcceptedAsync(
                await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword }),
                "twoFactorCode");
        }

        await AssertProofNotAcceptedAsync(
            await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity", new { twoFactorRecoveryCode = codes[0] }),
            "twoFactorCode");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/test/reauth")).StatusCode);
        Assert.Equal((0, 2, false), await LockoutStateAsync(factory, user));

        var wrong = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity", new { twoFactorCode = "000000" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Equal(1, (await LockoutStateAsync(factory, user)).Failed);

        var code = await TestHelpers.GenerateAuthenticatorCodeAsync(factory, user);
        await TestHelpers.ConfirmIdentityAsync(client, new { twoFactorCode = code });
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/test/reauth")).StatusCode);
    }

    [Fact]
    public async Task Strongest_PasswordOnlyAccount_StillConfirmsWithPassword()
    {
        using var factory = Host(ReAuthProofPolicy.StrongestAvailable);
        var email = $"policy-pwd-{Guid.NewGuid():N}@test.local";
        await TestHelpers.SeedUserAsync(factory, email);
        using var client = TestHelpers.CreateClientWithCookies(factory);
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword);

        Assert.Equal(["password"], await AcceptedProofsAsync(client));
        await TestHelpers.ConfirmIdentityAsync(client, new { password = TestHelpers.DefaultPassword });
    }

    [Fact]
    public async Task Strongest_PasskeyAndPassword_NoTwoFactor_PasswordPlusEmailCodeFallback()
    {
        using var factory = Host(ReAuthProofPolicy.StrongestAvailable, emailCode: true);
        var (client, user) = await SignInPasswordUserWithStoredPasskeyAsync(factory, "policy-fallback");

        Assert.Equal(["passkey", "password+emailCode"], await AcceptedProofsAsync(client));
        await AssertProofNotAcceptedAsync(
            await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword }),
            "password+emailCode");

        // Email code alone stays refused for an account that has a stronger factor.
        var code = await SendStepUpCodeAsync(factory, client, user.Email!);
        await AssertProofNotAcceptedAsync(
            await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity", new { emailCode = code }),
            "password+emailCode");

        // A wrong password does not spend the code and counts toward lockout.
        var wrongPassword = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/confirmIdentity", new { password = "WrongPass1!", emailCode = code });
        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);
        Assert.Equal(1, (await LockoutStateAsync(factory, user)).Failed);

        await TestHelpers.ConfirmIdentityAsync(client, new { password = TestHelpers.DefaultPassword, emailCode = code });
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/test/reauth")).StatusCode);
        Assert.Equal(0, (await LockoutStateAsync(factory, user)).Failed);

        // The code is single use.
        var replay = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword, emailCode = code });
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
    }

    [Fact]
    public async Task Strongest_PasskeyAndPassword_RightPasswordWrongCode_DoesNotResetLockout()
    {
        using var factory = Host(ReAuthProofPolicy.StrongestAvailable, emailCode: true);
        var (client, user) = await SignInPasswordUserWithStoredPasskeyAsync(factory, "policy-fallback-code");
        await SendStepUpCodeAsync(factory, client, user.Email!);
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            await userManager.AccessFailedAsync((await userManager.FindByIdAsync(user.Id))!);
        }

        var response = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword, emailCode = "000000" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(2, (await LockoutStateAsync(factory, user)).Failed);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task Strongest_FallbackOff_WhenDisabledOrEmailCodeUnregistered(bool allowFallbacks, bool emailCode)
    {
        using var factory = Host(ReAuthProofPolicy.StrongestAvailable, emailCode, allowFallbacks);
        var (client, _) = await SignInPasswordUserWithStoredPasskeyAsync(factory, "policy-nofallback");

        Assert.Equal(["passkey"], await AcceptedProofsAsync(client));
        await AssertProofNotAcceptedAsync(
            await TestHelpers.PostWithCsrfAsync(
                client, "/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword, emailCode = "123456" }),
            "passkey");
        if (emailCode)
        {
            var send = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/emailCode/send", null);
            Assert.Equal(HttpStatusCode.BadRequest, send.StatusCode);
        }
    }

    [Fact]
    public async Task Strongest_PasskeyOnlyAccount_ConfirmsWithAVerifiedPasskey_NotWithEmailCode()
    {
        using var factory = Host(ReAuthProofPolicy.StrongestAvailable, emailCode: true);
        var email = $"policy-pk-{Guid.NewGuid():N}@test.local";
        using var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var options = await TestHelpers.PostWithCsrfAsync(client, "/account/passkeys/register/options", new { email });
        var register = await TestHelpers.PostWithCsrfAsync(
            client,
            "/account/passkeys/register?useCookies=true",
            new { email, credentialJson = authenticator.CreateAttestation(await options.Content.ReadAsStringAsync(), origin) });
        Assert.True(register.StatusCode == HttpStatusCode.OK, await register.Content.ReadAsStringAsync());
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(email))!;
            user.EmailConfirmed = true;
            await userManager.UpdateAsync(user);
        }

        Assert.Equal(["passkey"], await AcceptedProofsAsync(client));
        var send = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/emailCode/send", null);
        Assert.Equal(HttpStatusCode.BadRequest, send.StatusCode);

        var requestOptions = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/passkeyOptions", new { });
        var requestBody = await requestOptions.Content.ReadAsStringAsync();
        await AssertProofNotAcceptedAsync(
            await TestHelpers.PostWithCsrfAsync(
                client,
                "/identity/confirmIdentity",
                new { credentialJson = authenticator.CreateAssertion(requestBody, origin, userVerified: false), emailCode = "123456" }),
            "passkey");

        var touchOnly = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/confirmIdentity",
            new { credentialJson = authenticator.CreateAssertion(await PasskeyOptionsAsync(client), origin, userVerified: false) });
        Assert.Equal(HttpStatusCode.Unauthorized, touchOnly.StatusCode);

        await TestHelpers.ConfirmIdentityAsync(
            client,
            new { credentialJson = authenticator.CreateAssertion(await PasskeyOptionsAsync(client), origin, userVerified: true) });
    }

    [Fact]
    public async Task Strongest_MalformedBody_Returns400WithTheNewMessage()
    {
        using var factory = Host(ReAuthProofPolicy.StrongestAvailable);
        var (client, _) = await SignInTwoFactorUserAsync(factory, "policy-malformed");

        var response = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword, twoFactorCode = "123456" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("password+emailCode", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    // ---- Startup ----

    [Theory]
    [InlineData(ReAuthProofPolicy.AnyFactor, "preferred", true)]
    [InlineData(ReAuthProofPolicy.StrongestAvailable, "required", true)]
    [InlineData(ReAuthProofPolicy.StrongestAvailable, "REQUIRED", true)]
    [InlineData(ReAuthProofPolicy.StrongestAvailable, "preferred", false)]
    [InlineData(ReAuthProofPolicy.StrongestAvailable, "discouraged", false)]
    [InlineData(ReAuthProofPolicy.StrongestAvailable, null, false)]
    public void Validator_StrongestAvailable_NeedsUserVerificationRequired(ReAuthProofPolicy policy, string? uv, bool valid)
    {
        var validator = new AuthEndpointsReAuthOptionsValidator(
            Options.Create(new IdentityPasskeyOptions { UserVerificationRequirement = uv }));

        var result = validator.Validate(null, new AuthEndpointsReAuthOptions { ProofPolicy = policy });

        Assert.Equal(valid, result.Succeeded);
    }

    [Fact]
    public void Validator_RejectsAnUndefinedPolicy()
    {
        var result = new AuthEndpointsReAuthOptionsValidator().Validate(
            null,
            new AuthEndpointsReAuthOptions { ProofPolicy = (ReAuthProofPolicy)7 });

        Assert.True(result.Failed);
    }

    [Fact]
    public void Host_StrongestAvailableWithRelaxedUserVerification_FailsAtStartup()
    {
        using var root = new TestWebApplicationFactory();
        using var factory = root.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
        {
            services.Configure<AuthEndpointsReAuthOptions>(o => o.ProofPolicy = ReAuthProofPolicy.StrongestAvailable);
            services.Configure<IdentityPasskeyOptions>(o => o.UserVerificationRequirement = "preferred");
        }));

        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        Assert.Contains("UserVerificationRequirement", ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void StartupWarning_NamesTheAccountsLeftWithOneWayToStepUp()
    {
        using var any = Host(ReAuthProofPolicy.AnyFactor, emailCode: false);
        Assert.Null(ReAuthProofPolicyStartup.Warning(any.Services));

        using var withEmail = Host(ReAuthProofPolicy.StrongestAvailable, emailCode: true);
        Assert.Null(ReAuthProofPolicyStartup.Warning(withEmail.Services));

        using var off = Host(ReAuthProofPolicy.StrongestAvailable, emailCode: true, allowFallbacks: false);
        Assert.Contains("AllowEmailCodeFallbacks is false", ReAuthProofPolicyStartup.Warning(off.Services), StringComparison.Ordinal);

        using var noEmail = Host(ReAuthProofPolicy.StrongestAvailable, emailCode: false);
        Assert.Contains("email-code send is not registered", ReAuthProofPolicyStartup.Warning(noEmail.Services), StringComparison.Ordinal);
    }

    // ---- Helpers ----

    private static ReAuthStepUpRules Rules(ReAuthProofPolicy policy, bool allowFallbacks = true)
        => new(Options.Create(new AuthEndpointsReAuthOptions { ProofPolicy = policy, AllowEmailCodeFallbacks = allowFallbacks }));

    private WebApplicationFactory<Program> Host(ReAuthProofPolicy policy, bool emailCode = false, bool allowFallbacks = true)
    {
        var root = new TestWebApplicationFactory();
        var factory = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AE_EMAIL_CODE", emailCode ? "true" : "false");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AE_EMAIL_CODE"] = emailCode ? "true" : "false",
            }));
            builder.ConfigureServices(services => services.Configure<AuthEndpointsReAuthOptions>(o =>
            {
                o.ProofPolicy = policy;
                o.AllowEmailCodeFallbacks = allowFallbacks;
            }));
        });
        _roots.Add(root);
        return factory;
    }

    private static async Task<(HttpClient Client, TestAppUser User)> SignInTwoFactorUserAsync(
        WebApplicationFactory<Program> factory,
        string prefix)
    {
        var email = $"{prefix}-{Guid.NewGuid():N}@test.local";
        var user = await TestHelpers.SeedUserAsync(factory, email, twoFactorEnabled: true);
        await TestHelpers.GenerateRecoveryCodesAsync(factory, user, 2);
        var client = TestHelpers.CreateClientWithCookies(factory);
        await TestHelpers.LoginCookieAsync(
            client, email, TestHelpers.DefaultPassword, await TestHelpers.GenerateAuthenticatorCodeAsync(factory, user));
        return (client, user);
    }

    /// <summary>A password account with a stored passkey record. Enough for the rules; no ceremony needed.</summary>
    private static async Task<(HttpClient Client, TestAppUser User)> SignInPasswordUserWithStoredPasskeyAsync(
        WebApplicationFactory<Program> factory,
        string prefix)
    {
        var email = $"{prefix}-{Guid.NewGuid():N}@test.local";
        var user = await TestHelpers.SeedUserAsync(factory, email);
        var client = TestHelpers.CreateClientWithCookies(factory);
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword);
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var tracked = (await userManager.FindByIdAsync(user.Id))!;
        var passkey = new UserPasskeyInfo(
            credentialId: Guid.NewGuid().ToByteArray(),
            publicKey: [1, 2, 3],
            createdAt: DateTimeOffset.UtcNow,
            signCount: 0,
            transports: null,
            isUserVerified: true,
            isBackupEligible: false,
            isBackedUp: false,
            attestationObject: [],
            clientDataJson: []);
        Assert.True((await userManager.AddOrUpdatePasskeyAsync(tracked, passkey)).Succeeded);
        // Adding a passkey rotates the stamp; sign in again.
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword);
        return (client, tracked);
    }

    private static async Task<string> SendStepUpCodeAsync(WebApplicationFactory<Program> factory, HttpClient client, string email)
    {
        var send = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/emailCode/send", null);
        Assert.True(send.StatusCode == HttpStatusCode.OK, await send.Content.ReadAsStringAsync());
        return factory.Services.GetRequiredService<CapturingEmailSender>().Snapshot()
            .Last(mail => mail.Email == email && mail.Purpose == EmailCodePurpose.ReAuth).Body;
    }

    private static async Task<string[]> AcceptedProofsAsync(HttpClient client)
    {
        var response = await client.GetAsync("/identity/manage/authMethods");
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, body);
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("acceptedProofs").EnumerateArray().Select(e => e.GetString()!).ToArray();
    }

    private static async Task<string> PasskeyOptionsAsync(HttpClient client)
    {
        var response = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/passkeyOptions", new { });
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, body);
        return body;
    }

    private static async Task AssertProofNotAcceptedAsync(HttpResponseMessage response, params string[] acceptedProofs)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode} {body}");
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("ProofNotAccepted", doc.RootElement.GetProperty("title").GetString());
        var listed = doc.RootElement.GetProperty("acceptedProofs").EnumerateArray().Select(e => e.GetString()!).ToArray();
        foreach (var proof in acceptedProofs)
        {
            Assert.Contains(proof, listed);
        }
    }

    private static async Task<(int Failed, int RecoveryCodes, bool LockedOut)> LockoutStateAsync(
        WebApplicationFactory<Program> factory,
        TestAppUser user)
    {
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var tracked = (await userManager.FindByIdAsync(user.Id))!;
        return (
            await userManager.GetAccessFailedCountAsync(tracked),
            await userManager.CountRecoveryCodesAsync(tracked),
            await userManager.IsLockedOutAsync(tracked));
    }
}
