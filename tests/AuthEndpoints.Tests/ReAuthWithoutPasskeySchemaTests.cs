using System.Data.Common;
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
using Microsoft.EntityFrameworkCore.Diagnostics;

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

    [Fact]
    public async Task AuthMethods_OffersEmailCode_ToPasswordlessAccount_BelowPasskeySchema()
    {
        var passkeyQueries = new PasskeyQueryCounter();
        await using var app = await StartAsync(emailCode: true, passkeyQueries);
        using var client = CreateClient(app);
        const string email = "no-passkeys-passwordless@test.local";
        await SeedAsync(app, email, password: null);
        var signIn = await client.PostAsync($"/test/sign-in?email={Uri.EscapeDataString(email)}", content: null);
        Assert.Equal(HttpStatusCode.NoContent, signIn.StatusCode);

        passkeyQueries.Reset();
        var methods = await client.GetAsync("/identity/manage/authMethods");
        Assert.Equal(HttpStatusCode.OK, methods.StatusCode);
        Assert.Equal(0, passkeyQueries.Count);
        using (var doc = JsonDocument.Parse(await methods.Content.ReadAsStringAsync()))
        {
            Assert.Equal(0, doc.RootElement.GetProperty("passkeyCount").GetInt32());
            Assert.True(doc.RootElement.GetProperty("emailCode").GetBoolean());
            var proofs = doc.RootElement.GetProperty("acceptedProofs").EnumerateArray().Select(e => e.GetString()).ToList();
            Assert.Contains("emailCode", proofs);
            Assert.DoesNotContain("passkey", proofs);
        }

        // The step-up send reads the passkeys through the same guard and offers the code.
        passkeyQueries.Reset();
        var sent = await TestHelpers.PostWithCsrfAsync(client, "/identity/confirmIdentity/emailCode/send", new { });
        Assert.Equal(HttpStatusCode.OK, sent.StatusCode);
        Assert.Equal(0, passkeyQueries.Count);
    }

    private static async Task<WebApplication> StartAsync(bool emailCode = false, PasskeyQueryCounter? passkeyQueries = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        var database = "NoPasskeySchema_" + Guid.NewGuid().ToString("N");
        // SQLite, not in-memory: issuing an email code opens a transaction, which the in-memory store rejects.
        builder.Services.AddDbContext<NoPasskeyDbContext>(o =>
        {
            if (emailCode)
            {
                o.UseSqlite($"Data Source={Path.Combine(Path.GetTempPath(), database)}.sqlite;Pooling=False");
                if (passkeyQueries is not null)
                {
                    o.AddInterceptors(passkeyQueries);
                }
            }
            else
            {
                o.UseInMemoryDatabase(database);
            }
        });
        var auth = builder.Services.AddAuthEndpoints<TestAppUser>()
            .AddEntityFrameworkStores<NoPasskeyDbContext>()
            .AddPassword()
            .ConfigureIdentity(o => o.Stores.SchemaVersion = IdentitySchemaVersions.Version2);
        if (emailCode)
        {
            auth.AddEmailCode();
        }

        builder.Services.AddTransient<IEmailSender<TestAppUser>, TestEmailSender>();

        var app = builder.Build();
        if (emailCode)
        {
            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<NoPasskeyDbContext>();
            await db.Database.EnsureCreatedAsync();
        }
        app.UseAuthEndpoints();
        app.MapAuthEndpoints<TestAppUser>("/identity", AuthEndpointsSession.Cookie);
        app.MapPost("/test/sign-in", async (string email, SignInManager<TestAppUser> signIn, UserManager<TestAppUser> users) =>
        {
            var user = await users.FindByEmailAsync(email);
            await signIn.SignInAsync(user!, isPersistent: false);
            return Results.NoContent();
        });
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

    private static async Task SeedAsync(WebApplication app, string email, string? password = TestHelpers.DefaultPassword)
    {
        using var scope = app.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
        var user = new TestAppUser { UserName = email, Email = email, EmailConfirmed = true };
        var created = password is null
            ? await userManager.CreateAsync(user)
            : await userManager.CreateAsync(user, password);
        Assert.True(created.Succeeded);
    }

    /// <summary>Counts reads of the passkey table, including ones that fail because the table does not exist.</summary>
    private sealed class PasskeyQueryCounter : DbCommandInterceptor
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Reset() => Interlocked.Exchange(ref _count, 0);

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            Track(command);
            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override InterceptionResult<DbDataReader> ReaderExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result)
        {
            Track(command);
            return base.ReaderExecuting(command, eventData, result);
        }

        private void Track(DbCommand command)
        {
            if (command.CommandText.Contains("AspNetUserPasskeys", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref _count);
            }
        }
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
