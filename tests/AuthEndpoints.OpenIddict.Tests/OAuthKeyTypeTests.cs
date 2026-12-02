using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Microsoft.Extensions.DependencyInjection;
using static AuthEndpoints.OpenIddict.Tests.OAuthTestHost;

namespace AuthEndpoints.OpenIddict.Tests;

/// <summary>
/// #409 Step 1: <c>AddOAuthServer&lt;TUser, TKey&gt;</c>, <c>AddAuthEndpointsOpenIddict&lt;TUser, TKey&gt;</c> and
/// <c>UseAuthEndpointsOpenIddict&lt;TUser, TKey&gt;</c> close every key-typed service and store at compile time, the same
/// way the <c>&lt;TUser&gt;</c> methods do by reflection.
/// </summary>
public sealed class OAuthKeyTypeTests : IAsyncLifetime
{
    private readonly SqliteConnection _connection = new("Data Source=:memory:");

    public Task InitializeAsync() => _connection.OpenAsync();

    public async Task DisposeAsync() => await _connection.DisposeAsync();

    [Fact]
    public void String_key_registers_the_services_and_stores_closed_over_string()
    {
        var services = new ServiceCollection();
        services.AddOAuthServer<IdentityUser, string>(Valid).AddEntityFrameworkStores<TestDb>();

        AssertClosedOver<TestDb, string>(services);
    }

    [Fact]
    public void Guid_key_registers_the_services_and_stores_closed_over_Guid()
    {
        var services = new ServiceCollection();
        services.AddOAuthServer<IdentityUser<Guid>, Guid>(Valid).AddEntityFrameworkStores<GuidDb>();

        AssertClosedOver<GuidDb, Guid>(services);
    }

    [Fact]
    public void AddAuthEndpointsOpenIddict_with_the_key_registers_the_same_types()
    {
        var services = new ServiceCollection();
        services.AddAuthEndpointsOpenIddict<IdentityUser<Guid>, Guid>(Valid).AddEntityFrameworkStores<GuidDb>();

        AssertClosedOver<GuidDb, Guid>(services);
    }

    // The <TUser> methods find the key type at runtime and must end up with exactly the same registrations.
    [Fact]
    public void The_user_only_methods_register_the_same_types_as_the_key_overloads()
    {
        var byKey = new ServiceCollection();
        byKey.AddOAuthServer<IdentityUser<Guid>, Guid>(Valid).AddEntityFrameworkStores<GuidDb>();
        var byUser = new ServiceCollection();
        byUser.AddOAuthServer<IdentityUser<Guid>>(Valid).AddEntityFrameworkStores<GuidDb>();

        AssertClosedOver<GuidDb, Guid>(byUser);
        Assert.Equal(Registrations(byKey), Registrations(byUser));

        var openIddict = new ServiceCollection();
        openIddict.AddAuthEndpointsOpenIddict<IdentityUser>(Valid).AddEntityFrameworkStores<TestDb>();
        AssertClosedOver<TestDb, string>(openIddict);
    }

    [Fact]
    public void The_model_overload_builds_the_same_model()
    {
        using var byKey = new GuidDb(Options<GuidDb>(), keyOverload: true);
        using var byUser = new GuidDb(Options<GuidDb>(), keyOverload: false);

        foreach (var entity in new[] { typeof(OAuthRequest<Guid>), typeof(OAuthDeveloperApp<Guid>) })
        {
            Assert.Equal(Describe(byUser.Model.FindEntityType(entity)!), Describe(byKey.Model.FindEntityType(entity)!));
        }

        Assert.Equal(typeof(Guid), byKey.Model.FindEntityType(typeof(OAuthRequest<Guid>))!.FindProperty("UserId")!.ClrType);
        Assert.Null(byKey.Model.FindEntityType(typeof(OAuthRequest<string>)));
    }

    // A Guid-keyed server, end to end through the EF stores: map-time store check, then a pending request written and read back.
    [Fact]
    public async Task Guid_key_server_maps_and_its_stores_round_trip()
    {
        await using var app = Build<GuidDb>(
            services =>
            {
                services.AddIdentity<IdentityUser<Guid>, IdentityRole<Guid>>().AddEntityFrameworkStores<GuidDb>();
                services.AddOAuthServer<IdentityUser<Guid>, Guid>(Valid).AddEntityFrameworkStores<GuidDb>();
            });
        app.MapOAuthServer();

        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GuidDb>();
        await db.Database.EnsureCreatedAsync();
        var user = new IdentityUser<Guid> { Id = Guid.NewGuid(), UserName = "guid-user" };
        Assert.True((await scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser<Guid>>>().CreateAsync(user)).Succeeded);

        var requests = scope.ServiceProvider.GetRequiredService<IOAuthRequestStore<Guid>>();
        var now = DateTimeOffset.UtcNow;
        var request = new OAuthRequest<Guid>
        {
            UserId = user.Id,
            ClientId = "client",
            ClientName = "Client",
            RedirectUri = "https://app.example/callback",
            RedirectHost = "app.example",
            CodeChallenge = new string('c', 43),
            Scope = "api",
            Resource = "",
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(10),
        };
        await requests.CreateAsync(request, default);
        Assert.Equal(user.Id, (await requests.FindLiveAsync(request.Id, user.Id, now, default))?.UserId);
    }

    // A server keyed by Guid over a model keyed by string: the map-time store check fails instead of the first request.
    [Fact]
    public void A_server_key_that_does_not_match_the_model_fails_when_mapped()
    {
        var app = Build<TestDb>(
            services =>
            {
                services.AddIdentity<IdentityUser, IdentityRole>().AddEntityFrameworkStores<TestDb>();
                services.AddOAuthServer<IdentityUser<Guid>, Guid>(Valid).AddEntityFrameworkStores<TestDb>();
            },
            "Production");

        var error = Assert.Throws<InvalidOperationException>(() => app.MapOAuthServer());
        Assert.Contains("TestDb has no OAuth server tables for user key type Guid", error.Message, StringComparison.Ordinal);
    }

    // The constraint is what makes a mismatched pair a compile error; closing the methods by hand shows it is there.
    [Fact]
    public void A_user_and_key_that_do_not_match_are_rejected_by_the_constraint()
    {
        var addOAuthServer = typeof(OAuthServerServiceCollectionExtensions).GetMethods()
            .Single(method => method.Name == nameof(OAuthServerServiceCollectionExtensions.AddOAuthServer) && method.GetGenericArguments().Length == 2);
        var useOpenIddict = typeof(OAuthServerModelBuilderExtensions).GetMethods()
            .Single(method => method.Name == nameof(OAuthServerModelBuilderExtensions.UseAuthEndpointsOpenIddict) && method.GetGenericArguments().Length == 2);

        Assert.Throws<ArgumentException>(() => addOAuthServer.MakeGenericMethod(typeof(IdentityUser), typeof(Guid)));
        Assert.Throws<ArgumentException>(() => useOpenIddict.MakeGenericMethod(typeof(IdentityUser<Guid>), typeof(string)));
        addOAuthServer.MakeGenericMethod(typeof(IdentityUser<Guid>), typeof(Guid));
    }

    [Fact]
    public void Registering_twice_fails_whichever_overload_came_first()
    {
        var services = new ServiceCollection();
        services.AddOAuthServer<IdentityUser, string>(Valid);
        Assert.Contains("already registered", Assert.Throws<InvalidOperationException>(() => services.AddOAuthServer<IdentityUser>(Valid)).Message, StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => services.AddOAuthServer<IdentityUser, string>(Valid));
    }

    [Fact]
    public void Stores_are_added_once_through_AddStores()
    {
        var services = new ServiceCollection();
        var oauth = services.AddOAuthServer<IdentityUser<Guid>, Guid>(Valid);
        var stores = new RecordingStores();
        Assert.Same(oauth, oauth.AddStores(stores));
        Assert.Equal((typeof(IdentityUser<Guid>), typeof(Guid)), stores.Seen);

        oauth.AddEntityFrameworkStores<GuidDb>();
        Assert.Throws<InvalidOperationException>(() => oauth.AddEntityFrameworkStores<GuidDb>());
        Assert.Throws<ArgumentNullException>(() => oauth.AddStores(null!));
    }

    private static void AssertClosedOver<TContext, TKey>(IServiceCollection services)
        where TContext : DbContext
        where TKey : IEquatable<TKey>
    {
        Assert.Equal(typeof(OAuthConsentService<TKey>), Implementation<IOAuthConsentService>(services));
        Assert.Equal(typeof(OAuthConnectedAppService<TKey>), Implementation<IOAuthConnectedAppService>(services));
        Assert.Equal(typeof(OAuthDeveloperAppService<TKey>), Implementation<OAuthDeveloperAppService<TKey>>(services));
        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IOAuthDeveloperAppService));
        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IOAuthDeveloperAppGate));
        Assert.Equal(typeof(OAuthServerCleanup<TKey>), Implementation<IOAuthServerCleanup>(services));
        Assert.Equal(typeof(OAuthServerMarker<TKey>), Implementation<OAuthServerMarker>(services));
        Assert.Equal(typeof(EntityFrameworkOAuthRequestStore<TContext, TKey>), Implementation<IOAuthRequestStore<TKey>>(services));
        Assert.Equal(typeof(EntityFrameworkOAuthDeveloperAppStore<TContext, TKey>), Implementation<IOAuthDeveloperAppStore<TKey>>(services));
    }

    private static Type? Implementation<TService>(IServiceCollection services)
        => Assert.Single(services, descriptor => descriptor.ServiceType == typeof(TService)).ImplementationType;

    private static string[] Registrations(IServiceCollection services)
        => services.Select(descriptor => $"{descriptor.ServiceType} -> {descriptor.ImplementationType?.ToString() ?? "(factory or instance)"}").ToArray();

    private static string[] Describe(Microsoft.EntityFrameworkCore.Metadata.IEntityType entity)
        =>
        [
            entity.GetTableName()!,
            .. entity.GetProperties().Select(property => $"{property.Name}:{property.ClrType.Name}:{property.GetMaxLength()}:{property.IsNullable}"),
            .. entity.GetIndexes().Select(index => index.GetDatabaseName()!),
            .. entity.GetForeignKeys().Select(key => $"{key.GetConstraintName()}:{key.PrincipalEntityType.ClrType.Name}:{key.DeleteBehavior}"),
        ];

    private static void Valid(OAuthServerOptions options)
    {
        options.Issuer = new Uri(Issuer);
        options.Audience = Audience;
        options.Scopes.Add("api");
        options.LoginUrl = LoginUrl;
        options.ConsentUrl = ConsentUrl;
        options.Certificates.UseEphemeralKeys = true;
        options.CleanupInterval = TimeSpan.Zero;
    }

    private static DbContextOptions<TContext> Options<TContext>()
        where TContext : DbContext
        => new DbContextOptionsBuilder<TContext>().UseSqlite("Data Source=:memory:").Options;

    private WebApplication Build<TContext>(Action<IServiceCollection> services, string environment = "Development")
        where TContext : DbContext
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = environment });
        builder.WebHost.UseTestServer();
        builder.Services.AddDbContext<TContext>(options => options.UseSqlite(_connection));
        services(builder.Services);
        return builder.Build();
    }

    private sealed class RecordingStores : OAuthServerStores
    {
        public (Type User, Type Key) Seen { get; private set; }

        public override void Register<TUser, TKey>(OAuthServerBuilder builder) => Seen = (typeof(TUser), typeof(TKey));
    }

    internal sealed class GuidDb(DbContextOptions<GuidDb> options, bool keyOverload = true)
        : IdentityDbContext<IdentityUser<Guid>, IdentityRole<Guid>, Guid>(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            if (keyOverload)
            {
                builder.UseAuthEndpointsOpenIddict<IdentityUser<Guid>, Guid>();
            }
            else
            {
                builder.UseAuthEndpointsOpenIddict<IdentityUser<Guid>>();
            }
        }

        // EF caches one model per context type; the two overloads must not share it.
        protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder)
            => optionsBuilder.ReplaceService<Microsoft.EntityFrameworkCore.Infrastructure.IModelCacheKeyFactory, OverloadModelCacheKey>();

        protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
            => configurationBuilder.Properties<DateTimeOffset>().HaveConversion<DateTimeOffsetToBinaryConverter>();

        internal bool KeyOverload => keyOverload;
    }

    private sealed class OverloadModelCacheKey : Microsoft.EntityFrameworkCore.Infrastructure.IModelCacheKeyFactory
    {
        public object Create(DbContext context, bool designTime)
            => (context.GetType(), (context as GuidDb)?.KeyOverload, designTime);
    }
}
