using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AuthEndpoints.Tests;

/// <summary>
/// An explicit JSON null passes a <c>required</c> property. Null credentials must get the same answer for every
/// account state, so the status code does not reveal whether an email has an account.
/// </summary>
public class NullCredentialTests
{
    public static TheoryData<string, string, bool> Routes => new()
    {
        // host mode, route, RequireConfirmedAccount
        { "compose", "/identity/login", true },
        { "compose", "/identity/login", false },
        { "compose", "/identity/bearer/login", true },
        { "compose", "/identity/bearer/login", false },
        { "builder-cookie", "/auth/login", true },
        { "builder-cookie", "/auth/login", false },
        { "compose", "/identity/resetPassword", true },
        { "compose", "/identity/resetPassword", false },
        { "builder-cookie", "/auth/resetPassword", true },
    };

    [Theory]
    [MemberData(nameof(Routes))]
    public async Task NullCredential_GetsTheSameAnswerForEveryAccountState(string mode, string route, bool requireConfirmed)
    {
        await using var root = new TestWebApplicationFactory();
        using var factory = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AE_HOST_MODE", mode);
            builder.UseSetting("AE_REQUIRE_CONFIRMED_ACCOUNT", requireConfirmed ? "true" : "false");
        });

        var id = Guid.NewGuid().ToString("N");
        var confirmed = $"null-confirmed-{id}@test.local";
        var unconfirmed = $"null-unconfirmed-{id}@test.local";
        var locked = $"null-locked-{id}@test.local";
        var unknown = $"null-unknown-{id}@test.local";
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
        var answers = new List<(string Email, HttpStatusCode Status, string Body)>();
        foreach (var email in new[] { confirmed, unconfirmed, locked, unknown })
        {
            var json = route.EndsWith("/resetPassword", StringComparison.Ordinal)
                ? $"{{\"email\":\"{email}\",\"resetCode\":null,\"newPassword\":\"{TestHelpers.DefaultPassword}\"}}"
                : $"{{\"email\":\"{email}\",\"password\":null}}";
            var response = await PostAsync(client, route, json);
            answers.Add((email, response.StatusCode, Normalize(await response.Content.ReadAsStringAsync())));
        }

        Assert.All(answers, answer => Assert.NotEqual(HttpStatusCode.InternalServerError, answer.Status));
        Assert.Single(answers.Select(answer => (answer.Status, answer.Body)).Distinct());
    }

    private static async Task<HttpResponseMessage> PostAsync(HttpClient client, string route, string json)
    {
        HttpResponseMessage response = null!;
        for (var attempt = 0; attempt < 6; attempt++)
        {
            response = await client.PostAsync(route, new StringContent(json, Encoding.UTF8, "application/json"));
            if (response.StatusCode != HttpStatusCode.TooManyRequests)
            {
                break;
            }

            await Task.Delay(TimeSpan.FromSeconds(2));
        }

        return response;
    }

    private static string Normalize(string body)
    {
        if (string.IsNullOrEmpty(body) || JsonNode.Parse(body) is not JsonObject json)
        {
            return body;
        }

        json.Remove("traceId");
        return json.ToJsonString();
    }
}
