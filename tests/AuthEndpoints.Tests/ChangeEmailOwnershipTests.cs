using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthEndpoints.Tests;

public class ChangeEmailOwnershipTests : IClassFixture<TestWebApplicationFactory>
{
    private readonly TestWebApplicationFactory _factory;

    public ChangeEmailOwnershipTests(TestWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task ConfirmEmailChange_ToAnotherAccountsEmail_ChangesNothing()
    {
        var victimEmail = $"change-victim-{Guid.NewGuid():N}@test.local";
        var otherEmail = $"change-other-{Guid.NewGuid():N}@test.local";
        await TestHelpers.SeedUserAsync(_factory, victimEmail);
        var other = await TestHelpers.SeedUserAsync(_factory, otherEmail);

        await AssertChangeRefusedAsync(other, otherEmail, victimEmail, victimEmail);
    }

    [Fact]
    public async Task ConfirmEmailChange_ToAnAddressThatNormalizesToAnotherAccounts_ChangesNothing()
    {
        // U+017F (long s) upper-cases to 'S', so this address normalizes the same as the victim's.
        var local = $"s{Guid.NewGuid():N}";
        var victimEmail = $"{local}@test.local";
        var variant = $"ſ{local[1..]}@test.local";
        var otherEmail = $"change-fold-{Guid.NewGuid():N}@test.local";
        await TestHelpers.SeedUserAsync(_factory, victimEmail);
        var other = await TestHelpers.SeedUserAsync(_factory, otherEmail);

        await AssertChangeRefusedAsync(other, otherEmail, variant, victimEmail);
    }

    [Fact]
    public async Task ConfirmEmailChange_ToAnAddressThatIsNotAValidUserName_ChangesNothing()
    {
        // Nobody owns this address, but the default user-name rules refuse its characters.
        var email = $"change-name-{Guid.NewGuid():N}@test.local";
        var changed = $"\u00F1and\u00FA-{Guid.NewGuid():N}@test.local";
        var user = await TestHelpers.SeedUserAsync(_factory, email);
        var code = await TestHelpers.GenerateChangeEmailCodeAsync(_factory, user, changed);
        using var client = TestHelpers.CreateClientWithCookies(_factory);

        var response = await client.GetAsync(
            $"/identity/confirmEmail?userId={Uri.EscapeDataString(user.Id)}&code={Uri.EscapeDataString(code)}&changedEmail={Uri.EscapeDataString(changed)}");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var unchanged = (await userManager.FindByIdAsync(user.Id))!;
        Assert.Equal(email, unchanged.Email);
        Assert.Equal(userManager.NormalizeEmail(email), unchanged.NormalizedEmail);
        Assert.Equal(email, unchanged.UserName);
        Assert.Equal(userManager.NormalizeName(email), unchanged.NormalizedUserName);
        Assert.Null(await userManager.FindByEmailAsync(changed));
    }

    [Fact]
    public async Task ConfirmEmailChange_ToAFreeAddress_ChangesEmailAndUserNameTogether()
    {
        var email = $"change-ok-{Guid.NewGuid():N}@test.local";
        var changed = $"change-new-{Guid.NewGuid():N}@test.local";
        var user = await TestHelpers.SeedUserAsync(_factory, email);
        var code = await TestHelpers.GenerateChangeEmailCodeAsync(_factory, user, changed);
        using var client = TestHelpers.CreateClientWithCookies(_factory);

        var response = await client.GetAsync(
            $"/identity/confirmEmail?userId={Uri.EscapeDataString(user.Id)}&code={Uri.EscapeDataString(code)}&changedEmail={Uri.EscapeDataString(changed)}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var updated = (await userManager.FindByIdAsync(user.Id))!;
        Assert.Equal(changed, updated.Email);
        Assert.True(updated.EmailConfirmed);
        Assert.Equal(changed, updated.UserName);
        Assert.Equal(userManager.NormalizeName(changed), updated.NormalizedUserName);
    }

    private async Task AssertChangeRefusedAsync(TestAppUser other, string otherEmail, string changedEmail, string victimEmail)
    {
        var code = await TestHelpers.GenerateChangeEmailCodeAsync(_factory, other, changedEmail);
        using var client = TestHelpers.CreateClientWithCookies(_factory);

        var response = await client.GetAsync(
            $"/identity/confirmEmail?userId={Uri.EscapeDataString(other.Id)}&code={Uri.EscapeDataString(code)}&changedEmail={Uri.EscapeDataString(changedEmail)}");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var unchanged = (await userManager.FindByIdAsync(other.Id))!;
            Assert.Equal(otherEmail, unchanged.Email);
            Assert.Equal(userManager.NormalizeEmail(otherEmail), unchanged.NormalizedEmail);
            var normalized = userManager.NormalizeEmail(victimEmail);
            Assert.Equal(1, await userManager.Users.CountAsync(u => u.NormalizedEmail == normalized));
        }

        var forgot = await client.PostAsJsonAsync("/identity/forgotPassword", new { email = victimEmail });
        Assert.Equal(HttpStatusCode.OK, forgot.StatusCode);
    }
}
