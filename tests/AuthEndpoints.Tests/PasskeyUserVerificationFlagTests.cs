using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AuthEndpoints.Tests;

/// <summary>
/// Pins how ASP.NET Core Identity 10 handles passkey user verification (UV), which step-up relies on.
/// </summary>
public class PasskeyUserVerificationFlagTests
{
    [Fact]
    public async Task StepUp_WithIdentityDefaults_AsksForAndRequiresUserVerification()
    {
        using var factory = new TestWebApplicationFactory();
        var (client, authenticator, origin, _) = await RegisterPasskeyUserAsync(factory, "pk-uv-default");

        var optionsBody = await PasskeyOptionsAsync(client);
        using (var doc = JsonDocument.Parse(optionsBody))
        {
            // IdentityPasskeyOptions.UserVerificationRequirement defaults to "required".
            Assert.Equal("required", doc.RootElement.GetProperty("userVerification").GetString());
        }

        var touchOnly = await TestHelpers.PostWithCsrfAsync(
            client,
            "/identity/confirmIdentity",
            new { credentialJson = authenticator.CreateAssertion(optionsBody, origin, userVerified: false) });
        Assert.Equal(HttpStatusCode.Unauthorized, touchOnly.StatusCode);

        var verified = authenticator.CreateAssertion(await PasskeyOptionsAsync(client), origin, userVerified: true);
        await TestHelpers.ConfirmIdentityAsync(client, new { credentialJson = verified });
    }

    /// <summary>
    /// Identity returns the stored <see cref="UserPasskeyInfo"/> from an assertion, refreshing only the sign count and
    /// backup state. <see cref="UserPasskeyInfo.IsUserVerified"/> is the registration value, not the current ceremony's,
    /// so it cannot tell a touch-only assertion from a verified one. <c>confirmIdentity</c> stores the result's passkey,
    /// so the stored flag after a step-up is the flag the result carried.
    /// </summary>
    [Fact]
    public async Task AssertionResult_IsUserVerified_IsTheRegistrationValue_NotTheCurrentCeremony()
    {
        using var root = new TestWebApplicationFactory();
        using var factory = root.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.Configure<IdentityPasskeyOptions>(options => options.UserVerificationRequirement = "preferred")));
        var (client, authenticator, origin, email) = await RegisterPasskeyUserAsync(factory, "pk-uv-preferred");
        Assert.True(await StoredFlagAsync(factory, email));

        var touchOnly = authenticator.CreateAssertion(await PasskeyOptionsAsync(client), origin, userVerified: false);
        await TestHelpers.ConfirmIdentityAsync(client, new { credentialJson = touchOnly });

        Assert.True(await StoredFlagAsync(factory, email));
    }

    private static async Task<(HttpClient Client, SoftwareWebAuthnAuthenticator Authenticator, string Origin, string Email)>
        RegisterPasskeyUserAsync(WebApplicationFactory<Program> factory, string prefix)
    {
        var email = $"{prefix}-{Guid.NewGuid():N}@test.local";
        var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();

        var options = await TestHelpers.PostWithCsrfAsync(client, "/account/passkeys/register/options", new { email });
        var optionsBody = await options.Content.ReadAsStringAsync();
        Assert.True(options.StatusCode == HttpStatusCode.OK, optionsBody);
        var register = await TestHelpers.PostWithCsrfAsync(
            client,
            "/account/passkeys/register?useCookies=true",
            new { email, credentialJson = authenticator.CreateAttestation(optionsBody, origin, userVerified: true) });
        Assert.True(register.StatusCode == HttpStatusCode.OK, await register.Content.ReadAsStringAsync());
        return (client, authenticator, origin, email);
    }

    private static async Task<string> PasskeyOptionsAsync(HttpClient client)
    {
        var response = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/passkeyOptions", new { });
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, body);
        return body;
    }

    private static async Task<bool> StoredFlagAsync(WebApplicationFactory<Program> factory, string email)
    {
        using var scope = factory.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var user = (await userManager.FindByEmailAsync(email))!;
        return Assert.Single(await userManager.GetPasskeysAsync(user)).IsUserVerified;
    }
}
