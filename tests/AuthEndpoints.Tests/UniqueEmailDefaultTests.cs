using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthEndpoints.Tests;

/// <summary>With the library's Identity defaults, no two accounts can share an email.</summary>
public class UniqueEmailDefaultTests
{
    [Fact]
    public async Task Register_WithAnEmailOwnedByAnAccountWithAnotherUserName_CreatesNoSecondAccount()
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AE_HOST_MODE", "builder-cookie");
            builder.UseSetting("AE_REQUIRE_CONFIRMED_ACCOUNT", "false");
        });

        var email = $"unique-{Guid.NewGuid():N}@test.local";
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            Assert.True(userManager.Options.User.RequireUniqueEmail);
            var created = await userManager.CreateAsync(
                new TestAppUser { UserName = $"name-{Guid.NewGuid():N}", Email = email, EmailConfirmed = true },
                TestHelpers.DefaultPassword);
            Assert.True(created.Succeeded);
        }

        using var client = TestHelpers.CreateClientWithCookies(factory);
        var register = await TestHelpers.PostWithCsrfAsync(
            client,
            "/auth/register",
            new { email, password = TestHelpers.DefaultPassword },
            csrfPath: "/auth/csrfToken");

        // Same answer as a new registration, and still one account for the address.
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var normalized = userManager.NormalizeEmail(email);
            Assert.Equal(1, await userManager.Users.CountAsync(u => u.NormalizedEmail == normalized));
        }
    }
}
