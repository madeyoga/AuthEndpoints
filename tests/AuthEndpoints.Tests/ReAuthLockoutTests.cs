using System.Net;
using Microsoft.AspNetCore.Identity;

namespace AuthEndpoints.Tests;

public class ReAuthLockoutTests : IClassFixture<TestWebApplicationFactory>
{
    private readonly TestWebApplicationFactory _factory;

    public ReAuthLockoutTests(TestWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task ConfirmIdentity_WrongAuthenticatorCodes_CountTowardLockout()
    {
        var email = $"reauth-totp-lock-{Guid.NewGuid():N}@test.local";
        using var client = await SignInThenEnableTwoFactorAsync(email);
        var key = await AuthenticatorKeyAsync(email);

        var maxAttempts = MaxFailedAccessAttempts();
        var wrong = WrongCode(TotpHelper.GenerateCode(key));
        for (var i = 0; i < maxAttempts; i++)
        {
            var response = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity", new { twoFactorCode = wrong });
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        Assert.True(await IsLockedOutAsync(email));

        // Once locked out, even the right code gives no proof.
        var right = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/confirmIdentity",
            new { twoFactorCode = TotpHelper.GenerateCode(key) });
        Assert.Equal(HttpStatusCode.Unauthorized, right.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/test/reauth")).StatusCode);
    }

    [Fact]
    public async Task ConfirmIdentity_WrongRecoveryCode_CountsAsAccessFailure()
    {
        var email = $"reauth-recovery-fail-{Guid.NewGuid():N}@test.local";
        using var client = await SignInThenEnableTwoFactorAsync(email);

        var response = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/confirmIdentity",
            new { twoFactorRecoveryCode = "not-a-code" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(1, await AccessFailedCountAsync(email));
    }

    [Fact]
    public async Task ConfirmIdentity_LockedOutAccount_GetsNoProofFromAnyTwoFactorFactor()
    {
        var email = $"reauth-locked-{Guid.NewGuid():N}@test.local";
        using var client = await SignInThenEnableTwoFactorAsync(email);
        var key = await AuthenticatorKeyAsync(email);
        string recoveryCode;
        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(email))!;
            recoveryCode = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 1))!.Single();
        }

        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(email))!;
            await userManager.SetLockoutEnabledAsync(user, true);
            await userManager.SetLockoutEndDateAsync(user, DateTimeOffset.UtcNow.AddHours(1));
        }

        var totp = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/confirmIdentity",
            new { twoFactorCode = TotpHelper.GenerateCode(key) });
        Assert.Equal(HttpStatusCode.Unauthorized, totp.StatusCode);

        var recovery = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/confirmIdentity",
            new { twoFactorRecoveryCode = recoveryCode });
        Assert.Equal(HttpStatusCode.Unauthorized, recovery.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/test/reauth")).StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(email))!;
            Assert.Equal(1, await userManager.CountRecoveryCodesAsync(user));
        }
    }

    // Signs in with the password first, then turns on an authenticator, so the session needs no 2FA sign-in step.
    private async Task<HttpClient> SignInThenEnableTwoFactorAsync(string email)
    {
        await TestHelpers.SeedUserAsync(_factory, email);
        var client = TestHelpers.CreateClientWithCookies(_factory);
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword);
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var user = (await userManager.FindByEmailAsync(email))!;
        await userManager.SetLockoutEnabledAsync(user, true);
        await userManager.ResetAuthenticatorKeyAsync(user);
        Assert.True((await userManager.SetTwoFactorEnabledAsync(user, true)).Succeeded);
        return client;
    }

    private async Task<string> AuthenticatorKeyAsync(string email)
    {
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        return (await userManager.GetAuthenticatorKeyAsync((await userManager.FindByEmailAsync(email))!))!;
    }

    private int MaxFailedAccessAttempts()
    {
        using var scope = _factory.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>().Options.Lockout.MaxFailedAccessAttempts;
    }

    private async Task<bool> IsLockedOutAsync(string email)
    {
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        return await userManager.IsLockedOutAsync((await userManager.FindByEmailAsync(email))!);
    }

    private async Task<int> AccessFailedCountAsync(string email)
    {
        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        return await userManager.GetAccessFailedCountAsync((await userManager.FindByEmailAsync(email))!);
    }

    private static string WrongCode(string code) =>
        string.Concat(code.Select(c => (char)('0' + ((c - '0' + 1) % 10))));
}
