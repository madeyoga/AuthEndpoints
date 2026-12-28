using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Tests;

/// <summary>
/// A failed password sign-in runs one password-hash verify whatever the account state, so an unconfirmed or
/// locked-out account is not answered faster than an unknown email or a wrong password.
/// </summary>
public class PasswordTimingPaddingTests
{
    [Theory]
    [InlineData("builder-cookie", "/auth/login")]
    [InlineData("compose", "/auth/create")]
    public async Task FailedPasswordSignIn_RunsOneHashVerify_ForEveryAccountState(string mode, string route)
    {
        await using var root = new TestWebApplicationFactory();
        var counter = new VerifyCounter();
        using var factory = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AE_HOST_MODE", mode);
            builder.UseSetting("AE_REQUIRE_CONFIRMED_ACCOUNT", "true");
            builder.ConfigureTestServices(services =>
            {
                services.AddSingleton(counter);
                services.AddScoped<IPasswordHasher<TestAppUser>, CountingHasher>();
            });
        });

        var id = Guid.NewGuid().ToString("N");
        var confirmed = $"pad-confirmed-{id}@test.local";
        var unconfirmed = $"pad-unconfirmed-{id}@test.local";
        var locked = $"pad-locked-{id}@test.local";
        var unknown = $"pad-unknown-{id}@test.local";
        await TestHelpers.SeedUserAsync(factory, confirmed);
        await TestHelpers.SeedUserAsync(factory, unconfirmed, emailConfirmed: false);
        await TestHelpers.SeedUserAsync(factory, locked);
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(locked))!;
            await userManager.SetLockoutEnabledAsync(user, true);
            await userManager.SetLockoutEndDateAsync(user, DateTimeOffset.UtcNow.AddHours(1));
        }

        using var client = TestHelpers.CreateClientWithCookies(factory);
        foreach (var email in new[] { unknown, confirmed, unconfirmed, locked })
        {
            counter.Reset();
            var response = await PostAsync(client, route, new { email, password = "WrongPass1!" });
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.True(counter.Count == 1, $"{email}: {counter.Count} hash verifies");
        }
    }

    private static async Task<HttpResponseMessage> PostAsync(HttpClient client, string route, object body)
    {
        HttpResponseMessage response = null!;
        for (var attempt = 0; attempt < 6; attempt++)
        {
            response = await client.PostAsJsonAsync(route, body);
            if (response.StatusCode != HttpStatusCode.TooManyRequests)
            {
                break;
            }

            await Task.Delay(TimeSpan.FromSeconds(2));
        }

        return response;
    }

    private sealed class VerifyCounter
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Reset() => Interlocked.Exchange(ref _count, 0);

        public void Increment() => Interlocked.Increment(ref _count);
    }

    private sealed class CountingHasher(VerifyCounter counter, IOptions<PasswordHasherOptions> options) : IPasswordHasher<TestAppUser>
    {
        private readonly PasswordHasher<TestAppUser> _inner = new(options);

        public string HashPassword(TestAppUser user, string password) => _inner.HashPassword(user, password);

        public PasswordVerificationResult VerifyHashedPassword(TestAppUser user, string hashedPassword, string providedPassword)
        {
            counter.Increment();
            return _inner.VerifyHashedPassword(user, hashedPassword, providedPassword);
        }
    }
}
