using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthEndpoints.Identity;
using AuthEndpoints.Passkey;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthEndpoints.Tests;

public class PasskeyRemovalTests
{
    [Theory]
    [InlineData(false, 1, 0, false)]
    [InlineData(false, 2, 0, true)]
    [InlineData(true, 1, 0, true)]
    [InlineData(false, 1, 1, true)]
    [InlineData(false, 0, 1, false)]
    public void CanRemove_RefusesOnlyTheLastPasskey(bool hasPassword, int passkeyCount, int externalLogins, bool expected)
    {
        Assert.Equal(expected, PasskeyRemovalPolicy.CanRemove(hasPassword, passkeyCount, externalLogins));
    }

    [Fact]
    public async Task Delete_LastPasskey_WithoutPasswordOrExternalLogin_ReturnsValidationProblem()
    {
        await using var factory = new TestWebApplicationFactory();
        var email = $"pk-last-{Guid.NewGuid():N}@test.local";
        using var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var credentialId = await RegisterPasskeyAsync(client, authenticator, origin, email);
        var reauth = await ConfirmWithPasskeyAsync(client, authenticator, origin);

        var delete = await TestHelpers.SendWithCsrfAsync(
            client,
            HttpMethod.Delete,
            $"/account/passkeys/{credentialId}",
            body: null,
            reauth);
        await TestHelpers.AssertValidationErrorAsync(delete, PasskeyHttp.LastSignInMethod);

        var list = await client.GetAsync("/account/passkeys/");
        using var doc = JsonDocument.Parse(await list.Content.ReadAsStringAsync());
        var passkeys = doc.RootElement.GetProperty("passkeys");
        Assert.Equal(1, passkeys.GetArrayLength());
        Assert.Equal(credentialId, TestHelpers.TryGetString(passkeys[0], "credentialId", "CredentialId"));
    }

    [Fact]
    public async Task Delete_SparePasskey_Succeeds_AndLastRemainingPasskeyIsRefused()
    {
        await using var factory = new TestWebApplicationFactory();
        var email = $"pk-spare-{Guid.NewGuid():N}@test.local";
        using var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var firstId = await RegisterPasskeyAsync(client, authenticator, origin, email);
        var reauth = await ConfirmWithPasskeyAsync(client, authenticator, origin);

        var options = await TestHelpers.PostWithCsrfAsync(client, "/account/passkeys/creationOptions", new { }, reauth);
        var optionsBody = await options.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, options.StatusCode);
        var secondJson = authenticator.CreateAttestation(optionsBody, origin);
        var add = await TestHelpers.PostWithCsrfAsync(
            client,
            "/account/passkeys/",
            new { credentialJson = secondJson, name = "Phone" },
            reauth);
        var addBody = await add.Content.ReadAsStringAsync();
        Assert.True(add.StatusCode == HttpStatusCode.OK, addBody);
        using var addDoc = JsonDocument.Parse(addBody);
        var secondId = TestHelpers.TryGetString(addDoc.RootElement, "credentialId", "CredentialId");
        Assert.False(string.IsNullOrEmpty(secondId));

        var deleteFirst = await TestHelpers.SendWithCsrfAsync(
            client,
            HttpMethod.Delete,
            $"/account/passkeys/{firstId}",
            body: null,
            reauth);
        Assert.Equal(HttpStatusCode.OK, deleteFirst.StatusCode);

        var deleteLast = await TestHelpers.SendWithCsrfAsync(
            client,
            HttpMethod.Delete,
            $"/account/passkeys/{secondId}",
            body: null,
            reauth);
        await TestHelpers.AssertValidationErrorAsync(deleteLast, PasskeyHttp.LastSignInMethod);
    }

    [Fact]
    public async Task Delete_LastPasskey_WithExternalLogin_Succeeds()
    {
        await using var factory = new TestWebApplicationFactory();
        var email = $"pk-external-{Guid.NewGuid():N}@test.local";
        using var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var credentialId = await RegisterPasskeyAsync(client, authenticator, origin, email);

        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = await userManager.FindByEmailAsync(email);
            Assert.NotNull(user);
            var login = await userManager.AddLoginAsync(user, new UserLoginInfo("Contoso", "user-1", "Contoso"));
            Assert.True(login.Succeeded, string.Join("; ", login.Errors.Select(error => error.Description)));
        }

        var reauth = await ConfirmWithPasskeyAsync(client, authenticator, origin);
        var delete = await TestHelpers.SendWithCsrfAsync(
            client,
            HttpMethod.Delete,
            $"/account/passkeys/{credentialId}",
            body: null,
            reauth);
        var body = await delete.Content.ReadAsStringAsync();
        Assert.True(delete.StatusCode == HttpStatusCode.OK, body);
    }

    [Fact]
    public async Task Delete_Passkey_RotatesStamp_EndingOtherCredentials_AndKeepsCallerSignedIn()
    {
        await using var factory = new TestWebApplicationFactory();
        var email = $"pk-rotate-{Guid.NewGuid():N}@test.local";
        using var owner = TestHelpers.CreateClientWithCookies(factory);
        var origin = owner.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var removedId = await RegisterPasskeyAsync(owner, authenticator, origin, email);
        var ownerReauth = await ConfirmWithPasskeyAsync(owner, authenticator, origin);
        var keptId = await AddPasskeyAsync(owner, authenticator, origin, ownerReauth);

        // A second device signs in with the passkey that is about to be removed and confirms its identity with it.
        using var other = TestHelpers.CreateClientWithCookies(factory);
        var otherLogin = await PasskeyLoginAsync(other, authenticator, origin, email, removedId, useCookies: true);
        Assert.True(otherLogin.IsSuccessStatusCode, await otherLogin.Content.ReadAsStringAsync());
        var otherReauth = await ConfirmWithPasskeyAsync(other, authenticator, origin, removedId);

        // A third client holds a bearer refresh token from the same passkey.
        using var bearer = TestHelpers.CreateClientWithCookies(factory);
        var bearerLogin = await PasskeyLoginAsync(bearer, authenticator, origin, email, removedId, useCookies: false);
        var bearerBody = await bearerLogin.Content.ReadAsStringAsync();
        Assert.True(bearerLogin.StatusCode == HttpStatusCode.OK, bearerBody);
        using var bearerDoc = JsonDocument.Parse(bearerBody);
        var refreshToken = TestHelpers.TryGetString(bearerDoc.RootElement, "refreshToken", "RefreshToken");
        Assert.False(string.IsNullOrEmpty(refreshToken));

        string stampBefore;
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            stampBefore = (await userManager.GetSecurityStampAsync((await userManager.FindByEmailAsync(email))!))!;
        }

        var delete = await TestHelpers.SendWithCsrfAsync(
            owner,
            HttpMethod.Delete,
            $"/account/passkeys/{removedId}",
            body: null,
            ownerReauth);
        Assert.True(delete.StatusCode == HttpStatusCode.OK, await delete.Content.ReadAsStringAsync());

        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var stampAfter = await userManager.GetSecurityStampAsync((await userManager.FindByEmailAsync(email))!);
            Assert.NotEqual(stampBefore, stampAfter);
        }

        var refresh = await bearer.PostAsJsonAsync("/identity/bearer/refresh", new { refreshToken });
        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);

        var otherStepUp = await TestHelpers.PostWithCsrfAsync(other, "/account/passkeys/creationOptions", new { }, otherReauth);
        Assert.Equal(HttpStatusCode.Forbidden, otherStepUp.StatusCode);

        // The caller stays signed in, and its proof comes back renewed for the new stamp.
        Assert.Equal(HttpStatusCode.OK, (await owner.GetAsync("/identity/manage/info")).StatusCode);
        Assert.True(delete.Headers.TryGetValues(AuthEndpointsConstants.ReAuthHeaderName, out var renewed));
        var ownerStepUp = await TestHelpers.PostWithCsrfAsync(owner, "/account/passkeys/creationOptions", new { }, renewed!.Single());
        Assert.Equal(HttpStatusCode.OK, ownerStepUp.StatusCode);

        var list = await owner.GetAsync("/account/passkeys/");
        using var listDoc = JsonDocument.Parse(await list.Content.ReadAsStringAsync());
        var passkeys = listDoc.RootElement.GetProperty("passkeys");
        Assert.Equal(1, passkeys.GetArrayLength());
        Assert.Equal(keptId, TestHelpers.TryGetString(passkeys[0], "credentialId", "CredentialId"));
    }

    [Fact]
    public async Task Delete_Passkey_WhilePasswordIsRemovedConcurrently_KeepsASignInMethod()
    {
        await using var root = new TestWebApplicationFactory();
        var hook = new ConcurrentUserChange();
        using var factory = root.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton(hook);
            services.AddScoped<IUserValidator<TestAppUser>, ConcurrentUserChangeValidator>();
        }));
        var email = $"pk-race-{Guid.NewGuid():N}@test.local";
        using var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var credentialId = await RegisterPasskeyAsync(client, authenticator, origin, email);
        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var added = await userManager.AddPasswordAsync((await userManager.FindByEmailAsync(email))!, TestHelpers.DefaultPassword);
            Assert.True(added.Succeeded);
        }

        var reauth = await ConfirmWithPasskeyAsync(client, authenticator, origin);

        // While the delete is in flight, after its policy check, another request removes the password.
        hook.Arm(async () =>
        {
            using var scope = factory.Services.CreateScope();
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var removed = await userManager.RemovePasswordAsync((await userManager.FindByEmailAsync(email))!);
            Assert.True(removed.Succeeded);
        });
        var delete = await TestHelpers.SendWithCsrfAsync(
            client,
            HttpMethod.Delete,
            $"/account/passkeys/{credentialId}",
            body: null,
            reauth);
        Assert.Equal(HttpStatusCode.BadRequest, delete.StatusCode);

        using (var scope = factory.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var user = (await userManager.FindByEmailAsync(email))!;
            Assert.False(await userManager.HasPasswordAsync(user));
            var passkeys = await userManager.GetPasskeysAsync(user);
            Assert.Equal(credentialId, WebEncoders.Base64UrlEncode(Assert.Single(passkeys).CredentialId));
        }
    }

    [Fact]
    public async Task Delete_Passkey_WhileTheSamePasskeyIsRemovedConcurrently_DoesNotBringItBack()
    {
        await using var root = new TestWebApplicationFactory();
        var hook = new ConcurrentUserChange();
        using var factory = root.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton(hook);
            services.AddScoped<IUserValidator<TestAppUser>, ConcurrentUserChangeValidator>();
        }));
        var email = $"pk-double-{Guid.NewGuid():N}@test.local";
        using var client = TestHelpers.CreateClientWithCookies(factory);
        var origin = client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        var authenticator = factory.Services.GetRequiredService<SoftwareWebAuthnAuthenticator>();
        var removedId = await RegisterPasskeyAsync(client, authenticator, origin, email);
        var reauth = await ConfirmWithPasskeyAsync(client, authenticator, origin);
        var keptId = await AddPasskeyAsync(client, authenticator, origin, reauth);

        // While this delete is in flight, a second delete of the same passkey (a double submit) completes.
        hook.Arm(async () =>
        {
            using var scope = factory.Services.CreateScope();
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var removed = await userManager.RemovePasskeyAsync(
                (await userManager.FindByEmailAsync(email))!,
                WebEncoders.Base64UrlDecode(removedId));
            Assert.True(removed.Succeeded);
        });
        var delete = await TestHelpers.SendWithCsrfAsync(
            client,
            HttpMethod.Delete,
            $"/account/passkeys/{removedId}",
            body: null,
            reauth);
        Assert.Equal(HttpStatusCode.BadRequest, delete.StatusCode);

        using var check = factory.Services.CreateScope();
        var users = check.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var passkeys = await users.GetPasskeysAsync((await users.FindByEmailAsync(email))!);
        Assert.Equal(keptId, WebEncoders.Base64UrlEncode(Assert.Single(passkeys).CredentialId));
    }

    private sealed class ConcurrentUserChange
    {
        private Func<Task>? _next;

        public void Arm(Func<Task> change) => _next = change;

        public Task RunOnceAsync() => Interlocked.Exchange(ref _next, null)?.Invoke() ?? Task.CompletedTask;
    }

    // Runs inside UserManager's update, after the store call that removes the passkey and before the user row is saved.
    private sealed class ConcurrentUserChangeValidator(ConcurrentUserChange hook) : IUserValidator<TestAppUser>
    {
        public async Task<IdentityResult> ValidateAsync(UserManager<TestAppUser> manager, TestAppUser user)
        {
            await hook.RunOnceAsync();
            return IdentityResult.Success;
        }
    }

    private static async Task<string> AddPasskeyAsync(
        HttpClient client,
        SoftwareWebAuthnAuthenticator authenticator,
        string origin,
        string reauth)
    {
        var options = await TestHelpers.PostWithCsrfAsync(client, "/account/passkeys/creationOptions", new { }, reauth);
        var optionsBody = await options.Content.ReadAsStringAsync();
        Assert.True(options.StatusCode == HttpStatusCode.OK, optionsBody);
        var add = await TestHelpers.PostWithCsrfAsync(
            client,
            "/account/passkeys/",
            new { credentialJson = authenticator.CreateAttestation(optionsBody, origin), name = "Second" },
            reauth);
        var addBody = await add.Content.ReadAsStringAsync();
        Assert.True(add.StatusCode == HttpStatusCode.OK, addBody);
        using var doc = JsonDocument.Parse(addBody);
        return TestHelpers.TryGetString(doc.RootElement, "credentialId", "CredentialId")!;
    }

    private static async Task<HttpResponseMessage> PasskeyLoginAsync(
        HttpClient client,
        SoftwareWebAuthnAuthenticator authenticator,
        string origin,
        string email,
        string credentialId,
        bool useCookies)
    {
        var options = await TestHelpers.PostWithCsrfAsync(client, "/account/passkeys/requestOptions", new { email });
        var optionsBody = await options.Content.ReadAsStringAsync();
        Assert.True(options.StatusCode == HttpStatusCode.OK, optionsBody);
        var assertion = authenticator.CreateAssertion(optionsBody, origin, credentialId);
        return await TestHelpers.PostWithCsrfAsync(
            client,
            useCookies ? "/account/passkeys/login?useCookies=true" : "/account/passkeys/login",
            new { credentialJson = assertion });
    }

    private static async Task<string> RegisterPasskeyAsync(
        HttpClient client,
        SoftwareWebAuthnAuthenticator authenticator,
        string origin,
        string email)
    {
        var options = await TestHelpers.PostWithCsrfAsync(
            client,
            "/account/passkeys/register/options",
            new { email });
        var optionsBody = await options.Content.ReadAsStringAsync();
        Assert.True(options.StatusCode == HttpStatusCode.OK, optionsBody);
        var credentialJson = authenticator.CreateAttestation(optionsBody, origin);
        var register = await TestHelpers.PostWithCsrfAsync(
            client,
            "/account/passkeys/register?useCookies=true",
            new { email, credentialJson });
        var body = await register.Content.ReadAsStringAsync();
        Assert.True(register.StatusCode == HttpStatusCode.OK, body);
        using var doc = JsonDocument.Parse(body);
        var credentialId = TestHelpers.TryGetString(doc.RootElement, "credentialId", "CredentialId");
        Assert.False(string.IsNullOrEmpty(credentialId));

        var info = await client.GetAsync("/identity/manage/info");
        Assert.Equal(HttpStatusCode.OK, info.StatusCode);
        return credentialId!;
    }

    private static async Task<string> ConfirmWithPasskeyAsync(
        HttpClient client,
        SoftwareWebAuthnAuthenticator authenticator,
        string origin,
        string? credentialId = null)
    {
        var options = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/passkeyOptions", new { });
        var optionsBody = await options.Content.ReadAsStringAsync();
        Assert.True(options.StatusCode == HttpStatusCode.OK, optionsBody);
        var credentialJson = authenticator.CreateAssertion(optionsBody, origin, credentialId);
        return await TestHelpers.ConfirmIdentityAsync(client, new { credentialJson });
    }
}
