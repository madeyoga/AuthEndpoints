using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthEndpoints.Identity;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Tests;

public class AuthenticatorRecoveryTests : IClassFixture<TestWebApplicationFactory>
{
    private readonly TestWebApplicationFactory _factory;

    public AuthenticatorRecoveryTests(TestWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task RecoveryCode_ReplacesAuthenticator_OldKeyWorksUntilComplete()
    {
        var (client, user, recoveryCodes) = await SignInWithTwoFactorAsync("recover-flow");
        var oldKey = await TestHelpers.GetAuthenticatorKeyAsync(_factory, user);

        var start = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/manage/2fa/recovery", new { twoFactorRecoveryCode = recoveryCodes[0] });
        var startBody = await start.Content.ReadAsStringAsync();
        Assert.True(start.StatusCode == HttpStatusCode.OK, startBody);
        Assert.True(start.Headers.CacheControl?.NoStore);
        using var startDoc = JsonDocument.Parse(startBody);
        var grant = startDoc.RootElement.GetProperty("recoveryGrant").GetString()!;
        var newKey = startDoc.RootElement.GetProperty("sharedKey").GetString()!;
        Assert.NotEqual(oldKey, newKey);
        Assert.Equal(recoveryCodes.Length - 1, startDoc.RootElement.GetProperty("recoveryCodesLeft").GetInt32());
        Assert.True(startDoc.RootElement.GetProperty("expiresInSeconds").GetInt32() > 0);

        // The old authenticator still works and is still the stored key.
        Assert.Equal(oldKey, await TestHelpers.GetAuthenticatorKeyAsync(_factory, user));
        Assert.True(await VerifyStoredCodeAsync(user, TotpHelper.GenerateCode(oldKey)));

        // The grant is not a ReAuth proof.
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/test/reauth")).StatusCode);

        var wrong = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/manage/2fa/recovery/complete",
            new { recoveryGrant = grant, twoFactorCode = TotpHelper.GenerateCode(oldKey) });
        await TestHelpers.AssertValidationErrorAsync(wrong, "InvalidTwoFactorCode");

        var complete = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/manage/2fa/recovery/complete",
            new { recoveryGrant = grant, twoFactorCode = TotpHelper.GenerateCode(newKey) });
        var completeBody = await complete.Content.ReadAsStringAsync();
        Assert.True(complete.StatusCode == HttpStatusCode.OK, completeBody);
        Assert.True(complete.Headers.CacheControl?.NoStore);
        using var completeDoc = JsonDocument.Parse(completeBody);
        var newCodes = completeDoc.RootElement.GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToArray();
        Assert.Equal(10, newCodes.Length);
        Assert.True(completeDoc.RootElement.GetProperty("isTwoFactorEnabled").GetBoolean());
        Assert.Equal(string.Empty, completeDoc.RootElement.GetProperty("sharedKey").GetString());

        Assert.Equal(newKey, await TestHelpers.GetAuthenticatorKeyAsync(_factory, user));
        Assert.False(await VerifyStoredCodeAsync(user, TotpHelper.GenerateCode(oldKey)));
        Assert.True(await VerifyStoredCodeAsync(user, TotpHelper.GenerateCode(newKey)));

        // The old recovery codes are gone and the caller stays signed in.
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/identity/manage/info")).StatusCode);
        var reuseCode = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/manage/2fa/recovery", new { twoFactorRecoveryCode = recoveryCodes[1] });
        Assert.Equal(HttpStatusCode.Unauthorized, reuseCode.StatusCode);

        // Completing rotated the stamp, so the grant is spent.
        var replay = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/manage/2fa/recovery/complete",
            new { recoveryGrant = grant, twoFactorCode = TotpHelper.GenerateCode(newKey) });
        await AssertGrantInvalidAsync(replay);
    }

    [Fact]
    public async Task WrongRecoveryCode_Is401_AndCountsTowardLockout()
    {
        var (client, user, _) = await SignInWithTwoFactorAsync("recover-wrong");

        var response = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/manage/2fa/recovery", new { twoFactorRecoveryCode = "not-a-code" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        Assert.Equal(1, await userManager.GetAccessFailedCountAsync((await userManager.FindByIdAsync(user.Id))!));
    }

    [Fact]
    public async Task LockedOutAccount_CannotStartRecovery_AndKeepsTheCode()
    {
        var (client, user, codes) = await SignInWithTwoFactorAsync("recover-locked");
        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var tracked = (await userManager.FindByIdAsync(user.Id))!;
            await userManager.SetLockoutEnabledAsync(tracked, true);
            await userManager.SetLockoutEndDateAsync(tracked, DateTimeOffset.UtcNow.AddMinutes(5));
        }

        var response = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/manage/2fa/recovery", new { twoFactorRecoveryCode = codes[0] });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            Assert.Equal(codes.Length, await userManager.CountRecoveryCodesAsync((await userManager.FindByIdAsync(user.Id))!));
        }
    }

    [Fact]
    public async Task TwoFactorOff_RecoveryCodeOpensNothing()
    {
        var email = $"recover-off-{Guid.NewGuid():N}@test.local";
        var user = await TestHelpers.SeedUserAsync(_factory, email);
        using var client = TestHelpers.CreateClientWithCookies(_factory);
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword);
        var codes = await TestHelpers.GenerateRecoveryCodesAsync(_factory, user, 2);

        var response = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/manage/2fa/recovery", new { twoFactorRecoveryCode = codes[0] });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Grant_IsBoundToTheUser()
    {
        var (clientA, _, codesA) = await SignInWithTwoFactorAsync("recover-owner");
        var (clientB, _, _) = await SignInWithTwoFactorAsync("recover-other");
        var (grant, newKey) = await StartAsync(clientA, codesA[0]);

        var response = await TestHelpers.PostWithCsrfAsync(
            clientB,
            "/identity/manage/2fa/recovery/complete",
            new { recoveryGrant = grant, twoFactorCode = TotpHelper.GenerateCode(newKey) });

        await AssertGrantInvalidAsync(response);
    }

    [Fact]
    public async Task Grant_IsVoidedByAStampChange()
    {
        var (client, user, codes) = await SignInWithTwoFactorAsync("recover-stamp");
        var (grant, newKey) = await StartAsync(client, codes[0]);
        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            await userManager.UpdateSecurityStampAsync((await userManager.FindByIdAsync(user.Id))!);
        }

        // Re-sign in: the stamp change ends the old cookie at its next validation.
        await TestHelpers.LoginCookieAsync(client, user.Email!, TestHelpers.DefaultPassword, await TestHelpers.GenerateAuthenticatorCodeAsync(_factory, user));
        var response = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/manage/2fa/recovery/complete",
            new { recoveryGrant = grant, twoFactorCode = TotpHelper.GenerateCode(newKey) });

        await AssertGrantInvalidAsync(response);
    }

    [Fact]
    public async Task CookieCaller_NeedsAntiforgery()
    {
        var (client, _, codes) = await SignInWithTwoFactorAsync("recover-csrf");

        var response = await client.PostAsJsonAsync("/identity/manage/2fa/recovery", new { twoFactorRecoveryCode = codes[0] });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public void Grant_IsBoundToSessionStampAndExpiry()
    {
        var time = new MutableTimeProvider(DateTimeOffset.UtcNow);
        var grants = new AuthenticatorRecoveryGrants(
            _factory.Services.GetRequiredService<IDataProtectionProvider>(),
            time,
            Options.Create(new AuthEndpointsReAuthOptions()));
        var (grant, lifetime) = grants.Create("user-1", "stamp-1", "sid-1", "KEY");

        Assert.Equal(TimeSpan.FromMinutes(5), lifetime);
        Assert.Equal("KEY", grants.Read(grant, "user-1", "stamp-1", "sid-1"));
        Assert.Null(grants.Read(grant, "user-1", "stamp-1", "sid-2"));
        Assert.Null(grants.Read(grant, "user-1", "stamp-1", sessionId: null));
        Assert.Null(grants.Read(grant, "user-1", "stamp-2", "sid-1"));
        Assert.Null(grants.Read(grant, "user-2", "stamp-1", "sid-1"));
        Assert.Null(grants.Read("not-a-grant", "user-1", "stamp-1", "sid-1"));

        time.Now = time.Now.Add(lifetime);
        Assert.Null(grants.Read(grant, "user-1", "stamp-1", "sid-1"));
    }

    [Fact]
    public async Task AuthenticatorCode_MatchesIdentityProvider()
    {
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var key = userManager.GenerateNewAuthenticatorKey();
        var now = DateTimeOffset.UtcNow;

        foreach (var offset in new[] { -60, -30, 0, 30, 60 })
        {
            Assert.True(AuthenticatorCode.Matches(key, TotpHelper.GenerateCode(key, now.AddSeconds(offset)), now));
        }

        Assert.False(AuthenticatorCode.Matches(key, TotpHelper.GenerateCode(key, now.AddSeconds(150)), now));
        Assert.False(AuthenticatorCode.Matches(key, "abc", now));
        Assert.False(AuthenticatorCode.Matches("!!", "123456", now));

        // Same answer as Identity's AuthenticatorTokenProvider for the stored key.
        var user = await TestHelpers.SeedUserAsync(_factory, $"recover-totp-{Guid.NewGuid():N}@test.local", twoFactorEnabled: true);
        var stored = await TestHelpers.GetAuthenticatorKeyAsync(_factory, user);
        var code = TotpHelper.GenerateCode(stored);
        Assert.True(AuthenticatorCode.Matches(stored, code, DateTimeOffset.UtcNow));
        Assert.True(await VerifyStoredCodeAsync(user, code));
    }

    private async Task<(HttpClient Client, TestAppUser User, string[] RecoveryCodes)> SignInWithTwoFactorAsync(string prefix)
    {
        var email = $"{prefix}-{Guid.NewGuid():N}@test.local";
        var user = await TestHelpers.SeedUserAsync(_factory, email, twoFactorEnabled: true);
        var codes = await TestHelpers.GenerateRecoveryCodesAsync(_factory, user, 3);
        var client = TestHelpers.CreateClientWithCookies(_factory);
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword, await TestHelpers.GenerateAuthenticatorCodeAsync(_factory, user));
        return (client, user, codes);
    }

    private static async Task<(string Grant, string NewKey)> StartAsync(HttpClient client, string recoveryCode)
    {
        var start = await TestHelpers.PostWithCsrfAsync(
            client, "/identity/manage/2fa/recovery", new { twoFactorRecoveryCode = recoveryCode });
        var body = await start.Content.ReadAsStringAsync();
        Assert.True(start.StatusCode == HttpStatusCode.OK, body);
        using var doc = JsonDocument.Parse(body);
        return (doc.RootElement.GetProperty("recoveryGrant").GetString()!, doc.RootElement.GetProperty("sharedKey").GetString()!);
    }

    private async Task<bool> VerifyStoredCodeAsync(TestAppUser user, string code)
    {
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var tracked = (await userManager.FindByIdAsync(user.Id))!;
        return await userManager.VerifyTwoFactorTokenAsync(tracked, userManager.Options.Tokens.AuthenticatorTokenProvider, code);
    }

    private static async Task AssertGrantInvalidAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, body);
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("RecoveryGrantInvalid", doc.RootElement.GetProperty("title").GetString());
    }

    private sealed class MutableTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
