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
