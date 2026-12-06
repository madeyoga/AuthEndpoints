using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthEndpoints.Sessions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Tests.Sessions;

/// <summary>
/// Active sessions with cookie sessions only: no JWT, so the model has no refresh-token table. Signing in, listing and
/// revoking must not touch the refresh-token store, which the EF stores cannot create without that table.
/// </summary>
public class CookieOnlyActiveSessionTests
{
    private const string Password = "Passw0rd!";

    [Fact]
    public async Task CookieSignIn_List_AndRevokeOthers_WorkWithoutTheRefreshTokenTable()
    {
        await using var host = await CookieOnlyHost.StartAsync();
        var email = $"cookie-only-{Guid.NewGuid():N}@test.local";
        await host.SeedAsync(email);

        using var phone = host.CreateClient();
        using var laptop = host.CreateClient();
        await host.SignInAsync(phone, email);
        await host.SignInAsync(laptop, email);

        var sessions = await phone.GetFromJsonAsync<List<ActiveSessionInfo>>("/identity/sessions");
        Assert.Equal(2, sessions!.Count);
        Assert.Single(sessions, s => s.Current);

        var confirm = await host.PostWithCsrfAsync(phone, "/identity/confirmIdentity", new { password = Password });
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        var revoked = await host.PostWithCsrfAsync(phone, "/identity/sessions/revokeOthers", new { });
        Assert.True(revoked.IsSuccessStatusCode, $"{(int)revoked.StatusCode} {await revoked.Content.ReadAsStringAsync()}");

        Assert.Equal(HttpStatusCode.Unauthorized, (await laptop.GetAsync("/identity/sessions")).StatusCode);
        var remaining = await phone.GetFromJsonAsync<List<ActiveSessionInfo>>("/identity/sessions");
        Assert.True(Assert.Single(remaining!).Current);
    }

    [Fact]
    public async Task RevokedAdoptedSession_IsNotRecreatedByReplayingTheOriginalCookie()
    {
        await using var host = await CookieOnlyHost.StartAsync();
        var email = $"cookie-adopt-{Guid.NewGuid():N}@test.local";
        await host.SeedAsync(email);

        // A cookie issued before active sessions were turned on carries no session id.
        var legacyCookie = await host.CookieWithoutSessionAsync(email);
        using var legacy = host.CreateRawClient();
        Assert.Equal(HttpStatusCode.OK, (await host.SendWithCookieAsync(legacy, legacyCookie)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.SendWithCookieAsync(legacy, legacyCookie)).StatusCode);

        using var owner = host.CreateClient();
        await host.SignInAsync(owner, email);
        var listed = await owner.GetFromJsonAsync<List<ActiveSessionInfo>>("/identity/sessions");
        Assert.Equal(2, listed!.Count);

        var confirm = await host.PostWithCsrfAsync(owner, "/identity/confirmIdentity", new { password = Password });
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        var revoked = await host.PostWithCsrfAsync(owner, "/identity/sessions/revokeOthers", new { });
        Assert.True(revoked.IsSuccessStatusCode, await revoked.Content.ReadAsStringAsync());

        // Replaying the original, id-less cookie must not adopt a new session.
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SendWithCookieAsync(legacy, legacyCookie)).StatusCode);
        var remaining = await owner.GetFromJsonAsync<List<ActiveSessionInfo>>("/identity/sessions");
        Assert.True(Assert.Single(remaining!).Current);

        // The cleanup job keeps the revoked record until it expires, so a replay after it runs is still refused.
        await host.CleanupAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SendWithCookieAsync(legacy, legacyCookie)).StatusCode);
        remaining = await owner.GetFromJsonAsync<List<ActiveSessionInfo>>("/identity/sessions");
        Assert.True(Assert.Single(remaining!).Current);
    }

    private sealed class CookieOnlyDbContext(DbContextOptions<CookieOnlyDbContext> options)
        : IdentityDbContext<TestAppUser>(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            builder.UseActiveSessions();
        }
    }

    private sealed class CookieOnlyHost : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly SqliteConnection _connection;

        private CookieOnlyHost(WebApplication app, SqliteConnection connection)
        {
            _app = app;
            _connection = connection;
        }

        public static async Task<CookieOnlyHost> StartAsync()
        {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync();

            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
            builder.WebHost.UseTestServer();
            builder.Services.AddDbContext<CookieOnlyDbContext>(o => o.UseSqlite(connection));
            builder.Services.AddAuthEndpoints<TestAppUser>().AddEntityFrameworkStores<CookieOnlyDbContext>()
                .ConfigureIdentity(identity => identity.SignIn.RequireConfirmedAccount = false)
                .AddPassword();
            builder.Services.AddActiveSessions<TestAppUser>();
            builder.Services.AddTransient<IEmailSender<TestAppUser>, TestEmailSender>();

            var app = builder.Build();
            using (var scope = app.Services.CreateScope())
            {
                await scope.ServiceProvider.GetRequiredService<CookieOnlyDbContext>().Database.EnsureCreatedAsync();
            }

            app.UseAuthEndpoints();
            app.MapAuthEndpoints<TestAppUser>("/identity", AuthEndpointsSession.Cookie);
            app.MapGroup("/identity").MapActiveSessionEndpoints<TestAppUser>();
            await app.StartAsync();
            return new CookieOnlyHost(app, connection);
        }

        public HttpClient CreateClient()
        {
            var server = _app.GetTestServer();
            return new HttpClient(new CookieContainerHandler { InnerHandler = server.CreateHandler() }) { BaseAddress = server.BaseAddress };
        }

        public async Task SeedAsync(string email)
        {
            using var scope = _app.Services.CreateScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var created = await users.CreateAsync(new TestAppUser { UserName = email, Email = email, EmailConfirmed = true }, Password);
            Assert.True(created.Succeeded, string.Join("; ", created.Errors.Select(e => e.Description)));
        }

        public async Task SignInAsync(HttpClient client, string email)
        {
            var response = await client.PostAsJsonAsync("/identity/login", new { email, password = Password });
            Assert.True(response.IsSuccessStatusCode, $"Login failed: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
        }

        public async Task CleanupAsync()
        {
            using var scope = _app.Services.CreateScope();
            await scope.ServiceProvider.GetRequiredService<ActiveSessionService>().CleanupAsync();
        }

        public HttpClient CreateRawClient()
        {
            var server = _app.GetTestServer();
            return new HttpClient(server.CreateHandler()) { BaseAddress = server.BaseAddress };
        }

        public async Task<string> CookieWithoutSessionAsync(string email)
        {
            using var scope = _app.Services.CreateScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<TestAppUser>>();
            var claims = scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestAppUser>>();
            var principal = await claims.CreateAsync((await users.FindByEmailAsync(email))!);
            var cookie = scope.ServiceProvider.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
                .Get(IdentityConstants.ApplicationScheme);
            var now = DateTimeOffset.UtcNow;
            var properties = new AuthenticationProperties { IssuedUtc = now, ExpiresUtc = now.AddDays(14) };
            var ticket = new AuthenticationTicket(principal, properties, IdentityConstants.ApplicationScheme);
            return $"{cookie.Cookie.Name}={cookie.TicketDataFormat.Protect(ticket)}";
        }

        public async Task<HttpResponseMessage> SendWithCookieAsync(HttpClient client, string cookie)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/identity/manage/info");
            request.Headers.Add("Cookie", cookie);
            return await client.SendAsync(request);
        }

        public async Task<HttpResponseMessage> PostWithCsrfAsync(HttpClient client, string url, object body)
        {
            using var csrf = await client.GetAsync("/identity/csrfToken");
            using var doc = JsonDocument.Parse(await csrf.Content.ReadAsStringAsync());
            using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
            request.Headers.Add("RequestVerificationToken", TestHelpers.TryGetString(doc.RootElement, "csrfToken", "CsrfToken"));
            return await client.SendAsync(request);
        }

        public async ValueTask DisposeAsync()
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
            await _connection.DisposeAsync();
        }
    }
}
