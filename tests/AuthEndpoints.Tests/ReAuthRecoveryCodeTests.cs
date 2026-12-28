using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;

namespace AuthEndpoints.Tests;

public class ReAuthRecoveryCodeTests : IClassFixture<TestWebApplicationFactory>
{
    private readonly TestWebApplicationFactory _factory;

    public ReAuthRecoveryCodeTests(TestWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task ConfirmIdentity_RecoveryCode_AfterTwoFactorDisabled_IsRefused()
    {
        var email = $"reauth-recovery-off-{Guid.NewGuid():N}@test.local";
        await TestHelpers.SeedUserAsync(_factory, email);
        using var client = TestHelpers.CreateClientWithCookies(_factory);
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword);

        string recoveryCode;
        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(email))!;
            await userManager.ResetAuthenticatorKeyAsync(user);
            Assert.True((await userManager.SetTwoFactorEnabledAsync(user, true)).Succeeded);
            recoveryCode = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 2))!.First();
            Assert.True((await userManager.SetTwoFactorEnabledAsync(user, false)).Succeeded);
        }

        var methods = await client.GetAsync("/identity/manage/authMethods");
        using (var doc = JsonDocument.Parse(await methods.Content.ReadAsStringAsync()))
        {
            Assert.False(doc.RootElement.GetProperty("recoveryCodes").GetBoolean());
        }

        var confirm = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/confirmIdentity",
            new { twoFactorRecoveryCode = recoveryCode });
        Assert.Equal(HttpStatusCode.Unauthorized, confirm.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/test/reauth")).StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(email))!;
            Assert.Equal(2, await userManager.CountRecoveryCodesAsync(user));
        }
    }

    [Fact]
    public async Task ConfirmIdentity_RecoveryCode_WithTwoFactorEnabled_StillWorks()
    {
        var email = $"reauth-recovery-on-{Guid.NewGuid():N}@test.local";
        await TestHelpers.SeedUserAsync(_factory, email);
        using var client = TestHelpers.CreateClientWithCookies(_factory);
        await TestHelpers.LoginCookieAsync(client, email, TestHelpers.DefaultPassword);

        string recoveryCode;
        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(email))!;
            await userManager.ResetAuthenticatorKeyAsync(user);
            Assert.True((await userManager.SetTwoFactorEnabledAsync(user, true)).Succeeded);
            recoveryCode = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 1))!.Single();
        }

        var methods = await client.GetAsync("/identity/manage/authMethods");
        using (var doc = JsonDocument.Parse(await methods.Content.ReadAsStringAsync()))
        {
            Assert.True(doc.RootElement.GetProperty("recoveryCodes").GetBoolean());
        }

        await TestHelpers.ConfirmIdentityAsync(client, new { twoFactorRecoveryCode = recoveryCode });
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/test/reauth")).StatusCode);
    }
}
