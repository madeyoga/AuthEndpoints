using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthEndpoints.EmailCode;
using AuthEndpoints.Identity;
using AuthEndpoints.Jwt;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;

namespace AuthEndpoints.Tests;

/// <summary>
/// A host below <see cref="IdentitySchemaVersions.Version3"/> has no passkey table, yet the EF user store still reports
/// passkey support. Step-up and account management must treat that as "no passkeys", not fail with 500.
/// </summary>
public class ReAuthWithoutPasskeySchemaTests
{
    [Fact]
    public async Task ConfirmIdentity_AndAuthMethods_WorkBelowPasskeySchema()
    {
        await using var app = await StartAsync();
        using var client = CreateClient(app);
        await SeedAsync(app, "no-passkeys@test.local");
        await TestHelpers.LoginCookieAsync(client, "no-passkeys@test.local", TestHelpers.DefaultPassword);

        var methods = await client.GetAsync("/identity/manage/authMethods");
        Assert.Equal(HttpStatusCode.OK, methods.StatusCode);
        using (var doc = JsonDocument.Parse(await methods.Content.ReadAsStringAsync()))
        {
            var proofs = doc.RootElement.GetProperty("acceptedProofs").EnumerateArray().Select(e => e.GetString()).ToList();
            Assert.Contains("password", proofs);
            Assert.DoesNotContain("passkey", proofs);
        }

        var wrong = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity", new { password = "Wrong-passw0rd!" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);

        var right = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity", new { password = TestHelpers.DefaultPassword });
        Assert.Equal(HttpStatusCode.OK, right.StatusCode);

        // The password is the only sign-in method, so removing it is refused instead of failing on the passkey count.
        var remove = await TestHelpers.SendWithCsrfAsync(client, HttpMethod.Delete, "/identity/manage/password", body: null);
        Assert.Equal(HttpStatusCode.BadRequest, remove.StatusCode);
        Assert.Contains("LastSignInMethod", await remove.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    private static async Task<WebApplication> StartAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        var database = "NoPasskeySchema_" + Guid.NewGuid().ToString("N");
        builder.Services.AddDbContext<NoPasskeyDbContext>(o => o.UseInMemoryDatabase(database));
        builder.Services.AddAuthEndpoints<TestAppUser>()
            .AddEntityFrameworkStores<NoPasskeyDbContext>()
            .AddPassword()
            .ConfigureIdentity(o => o.Stores.SchemaVersion = IdentitySchemaVersions.Version2);
        builder.Services.AddTransient<IEmailSender<TestAppUser>, TestEmailSender>();

        var app = builder.Build();
        app.UseAuthEndpoints();
        app.MapAuthEndpoints<TestAppUser>("/identity", AuthEndpointsSession.Cookie);
        await app.StartAsync();
        return app;
    }

    private static HttpClient CreateClient(WebApplication app)
    {
        var server = app.GetTestServer();
        var client = new HttpClient(new CookieContainerHandler { InnerHandler = server.CreateHandler() }) { BaseAddress = server.BaseAddress };
        TestHelpers.AttachWebAuthnOrigin(client);
        return client;
    }

    private static async Task SeedAsync(WebApplication app, string email)
    {
        using var scope = app.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var created = await userManager.CreateAsync(new TestAppUser { UserName = email, Email = email, EmailConfirmed = true }, TestHelpers.DefaultPassword);
        Assert.True(created.Succeeded);
    }

    // Its own type, so EF builds a model from Version2 instead of reusing TestDbContext's cached Version3 model.
    private sealed class NoPasskeyDbContext(DbContextOptions<NoPasskeyDbContext> options) : IdentityDbContext<TestAppUser>(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            builder.UseRefreshToken();
            builder.UseEmailCodes();
        }
    }
}
