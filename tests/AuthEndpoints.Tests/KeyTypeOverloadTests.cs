using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;

namespace AuthEndpoints.Tests;

/// <summary>
/// #409 Step 1: <c>AddAuthEndpoints&lt;TUser, TKey&gt;</c> and <c>AddAuthEndpoints&lt;TUser, TRole, TKey&gt;</c> let
/// <c>AddEntityFrameworkStores</c> register the Identity stores closed at compile time, instead of Identity's
/// <c>AddEntityFrameworkStores</c>, which closes them with <c>MakeGenericType</c>.
/// </summary>
public class KeyTypeOverloadTests
{
    [Fact]
    public void StringKey_WithoutRoles_RegistersUserOnlyStoreDirectly()
    {
        var builder = NewBuilder<TestDbContext>();
        builder.Services.AddAuthEndpoints<TestAppUser, string>().AddEntityFrameworkStores<TestDbContext>().AddPassword();

        Assert.Equal(typeof(UserOnlyStore<TestAppUser, TestDbContext, string>), Implementation<IUserStore<TestAppUser>>(builder.Services));
        Assert.DoesNotContain(builder.Services, descriptor => descriptor.ServiceType == typeof(IRoleStore<IdentityRole>));

        using var app = builder.Build();
        using var scope = app.Services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IUserStore<TestAppUser>>();
        Assert.IsType<UserOnlyStore<TestAppUser, TestDbContext, string>>(store);
        Assert.IsAssignableFrom<IUserPasskeyStore<TestAppUser>>(store);
        Assert.IsType<UserClaimsPrincipalFactory<TestAppUser>>(
            scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestAppUser>>());
    }

    [Fact]
    public void GuidKey_WithoutRoles_RegistersUserOnlyStoreDirectly()
    {
        var builder = NewBuilder<GuidDbContext>();
        builder.Services.AddAuthEndpoints<GuidUser, Guid>().AddEntityFrameworkStores<GuidDbContext>().AddPassword();

        Assert.Equal(typeof(UserOnlyStore<GuidUser, GuidDbContext, Guid>), Implementation<IUserStore<GuidUser>>(builder.Services));

        using var app = builder.Build();
        using var scope = app.Services.CreateScope();
        Assert.IsType<UserOnlyStore<GuidUser, GuidDbContext, Guid>>(scope.ServiceProvider.GetRequiredService<IUserStore<GuidUser>>());
    }

    [Fact]
    public void StringKey_WithRoles_RegistersUserStoreAndRoleStoreDirectly()
    {
        var builder = NewBuilder<TestRolesDbContext>();
        builder.Services.AddAuthEndpoints<TestAppUser, IdentityRole, string>().AddEntityFrameworkStores<TestRolesDbContext>().AddPassword();

        Assert.Equal(typeof(UserStore<TestAppUser, IdentityRole, TestRolesDbContext, string>), Implementation<IUserStore<TestAppUser>>(builder.Services));
        Assert.Equal(typeof(RoleStore<IdentityRole, TestRolesDbContext, string>), Implementation<IRoleStore<IdentityRole>>(builder.Services));

        using var app = builder.Build();
        using var scope = app.Services.CreateScope();
        Assert.IsAssignableFrom<IUserRoleStore<TestAppUser>>(scope.ServiceProvider.GetRequiredService<IUserStore<TestAppUser>>());
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>());
        Assert.IsType<UserClaimsPrincipalFactory<TestAppUser, IdentityRole>>(
            scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestAppUser>>());
    }

    [Fact]
    public void GuidKey_WithRoles_RegistersUserStoreAndRoleStoreDirectly()
    {
        var builder = NewBuilder<GuidDbContext>();
        builder.Services.AddAuthEndpoints<GuidUser, IdentityRole<Guid>, Guid>().AddEntityFrameworkStores<GuidDbContext>();

        Assert.Equal(typeof(UserStore<GuidUser, IdentityRole<Guid>, GuidDbContext, Guid>), Implementation<IUserStore<GuidUser>>(builder.Services));
        Assert.Equal(typeof(RoleStore<IdentityRole<Guid>, GuidDbContext, Guid>), Implementation<IRoleStore<IdentityRole<Guid>>>(builder.Services));

        using var app = builder.Build();
        using var scope = app.Services.CreateScope();
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>());
    }

    // The stores the key overloads pick work end to end: a Guid-keyed user in a role signs in and passes RequireRole.
    [Fact]
    public async Task GuidKey_WithRoles_SignsInAndCarriesRoleClaims()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.WebHost.UseTestServer();
        var path = Path.Combine(Path.GetTempPath(), $"ae-key-type-{Guid.NewGuid():N}.sqlite");
        builder.Services.AddDbContext<GuidDbContext>(o => o.UseSqlite($"Data Source={path}"));
        builder.Services.AddAuthEndpoints<GuidUser, IdentityRole<Guid>, Guid>()
            .AddEntityFrameworkStores<GuidDbContext>()
            .AddPassword()
            .AddIdentityBearer()
            .ConfigureIdentity(identity => identity.SignIn.RequireConfirmedAccount = false);
        await using var app = builder.Build();
        using (var scope = app.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<GuidDbContext>().Database.EnsureCreatedAsync();
            var roles = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
            Assert.True((await roles.CreateAsync(new IdentityRole<Guid>("Admin"))).Succeeded);
            var users = scope.ServiceProvider.GetRequiredService<UserManager<GuidUser>>();
            var user = new GuidUser { UserName = "guid@test.local", Email = "guid@test.local", EmailConfirmed = true };
            Assert.True((await users.CreateAsync(user, TestHelpers.DefaultPassword)).Succeeded);
            Assert.NotEqual(Guid.Empty, user.Id);
            Assert.True((await users.AddToRoleAsync(user, "Admin")).Succeeded);
        }

        app.UseAuthEndpoints();
        app.MapAuthEndpoints<GuidUser>("/auth", AuthEndpointsSession.IdentityBearer);
        app.MapGet("/admin", () => Results.Ok()).RequireAuthorization(policy => policy.RequireRole("Admin"));
        await app.StartAsync();
        try
        {
            var http = app.GetTestServer().CreateClient();
            var login = await http.PostAsJsonAsync("/auth/login", new { email = "guid@test.local", password = TestHelpers.DefaultPassword });
            Assert.Equal(HttpStatusCode.OK, login.StatusCode);
            using var body = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                "Bearer", TestHelpers.TryGetString(body.RootElement, "accessToken", "AccessToken"));

            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/admin")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/auth/manage/info")).StatusCode);
        }
        finally
        {
            await app.StopAsync();
            File.Delete(path);
        }
    }

    // The context stores users keyed by string; a Guid-keyed AddAuthEndpoints is refused with both key types named.
    [Fact]
    public void KeyThatDoesNotMatchTheContext_IsRejected()
    {
        var builder = NewBuilder<TestDbContext>();
        var auth = builder.Services.AddAuthEndpoints<GuidUser, Guid>();

        var error = Assert.Throws<InvalidOperationException>(() => auth.AddEntityFrameworkStores<TestDbContext>());
        Assert.Contains("TestDbContext stores users keyed by String", error.Message, StringComparison.Ordinal);
        Assert.Contains("Guid", error.Message, StringComparison.Ordinal);

        var roles = NewBuilder<TestRolesDbContext>().Services.AddAuthEndpoints<GuidUser, IdentityRole<Guid>, Guid>();
        Assert.Throws<InvalidOperationException>(() => roles.AddEntityFrameworkStores<TestRolesDbContext>());
    }

    // The constraints are what make a mismatched pair a compile error; closing the methods by hand shows they are there.
    [Fact]
    public void UserRoleAndKeyThatDoNotMatch_AreRejectedByTheConstraints()
    {
        var methods = typeof(AuthEndpointsServiceCollectionExtensions).GetMethods()
            .Where(method => method.Name == nameof(AuthEndpointsServiceCollectionExtensions.AddAuthEndpoints))
            .ToDictionary(method => method.GetGenericArguments().Length);

        Assert.Throws<ArgumentException>(() => methods[2].MakeGenericMethod(typeof(TestAppUser), typeof(Guid)));
        Assert.Throws<ArgumentException>(() => methods[3].MakeGenericMethod(typeof(GuidUser), typeof(IdentityRole), typeof(Guid)));
        methods[3].MakeGenericMethod(typeof(GuidUser), typeof(IdentityRole<Guid>), typeof(Guid));
    }

    // AddRoles<TRole>() after the two-argument overload: the role type is not known as IdentityRole<TKey> at compile time,
    // so the stores come from Identity's reflection path, which still works where dynamic code is supported.
    [Fact]
    public void KeyOverloadThenAddRoles_StillRegistersRoleStores()
    {
        var builder = NewBuilder<TestRolesDbContext>();
        builder.Services.AddAuthEndpoints<TestAppUser, string>().AddRoles<IdentityRole>().AddEntityFrameworkStores<TestRolesDbContext>();

        using var app = builder.Build();
        using var scope = app.Services.CreateScope();
        Assert.IsAssignableFrom<IUserRoleStore<TestAppUser>>(scope.ServiceProvider.GetRequiredService<IUserStore<TestAppUser>>());
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<IRoleStore<IdentityRole>>());
    }

    // A context with its own Identity entity types needs the store types Identity builds from them.
    [Fact]
    public void ContextWithCustomEntities_FallsBackToIdentityStores()
    {
        var builder = NewBuilder<CustomClaimDbContext>();
        builder.Services.AddAuthEndpoints<TestAppUser, IdentityRole, string>().AddEntityFrameworkStores<CustomClaimDbContext>();

        var store = Implementation<IUserStore<TestAppUser>>(builder.Services)!;
        Assert.Contains(typeof(CustomClaim), store.GenericTypeArguments);
    }

    // The single-argument methods keep Identity's own AddEntityFrameworkStores, and resolve the same stores.
    [Fact]
    public void UserOnlyOverload_KeepsIdentityStores()
    {
        var byUser = NewBuilder<TestRolesDbContext>();
        byUser.Services.AddAuthEndpoints<TestAppUser>().AddRoles<IdentityRole>().AddEntityFrameworkStores<TestRolesDbContext>();
        var byKey = NewBuilder<TestRolesDbContext>();
        byKey.Services.AddAuthEndpoints<TestAppUser, IdentityRole, string>().AddEntityFrameworkStores<TestRolesDbContext>();

        // Identity closes the full UserStore<…10 types> over the context's entity types; the overload names the short form,
        // which derives from the same closed type.
        var identityStore = Implementation<IUserStore<TestAppUser>>(byUser.Services)!;
        Assert.Equal(identityStore, Implementation<IUserStore<TestAppUser>>(byKey.Services)!.BaseType!.BaseType);
        Assert.Equal(
            byUser.Services.Select(descriptor => descriptor.ServiceType).Order(TypeNameOrder.Instance),
            byKey.Services.Select(descriptor => descriptor.ServiceType).Order(TypeNameOrder.Instance));
    }

    // A store package that only overrides Register<TUser> keeps working with the key overloads.
    [Fact]
    public void StorePackageWithoutKeyOverride_GetsTheUserOnlyCall()
    {
        var services = new ServiceCollection();
        var stores = new RecordingStores();
        services.AddAuthEndpoints<GuidUser, IdentityRole<Guid>, Guid>().AddStores(stores);

        Assert.Equal(typeof(GuidUser), stores.User);
    }

    private static Type? Implementation<TService>(IServiceCollection services)
        => Assert.Single(services, descriptor => descriptor.ServiceType == typeof(TService)).ImplementationType;

    private static WebApplicationBuilder NewBuilder<TContext>()
        where TContext : DbContext
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.WebHost.UseTestServer();
        var databaseName = "key-type-" + Guid.NewGuid().ToString("N");
        builder.Services.AddDbContext<TContext>(o => o.UseInMemoryDatabase(databaseName));
        return builder;
    }

    public class GuidUser : IdentityUser<Guid>
    {
    }

    public class GuidDbContext(DbContextOptions<GuidDbContext> options)
        : IdentityDbContext<GuidUser, IdentityRole<Guid>, Guid>(options);

    public class CustomClaim : IdentityUserClaim<string>
    {
    }

    public class CustomClaimDbContext(DbContextOptions<CustomClaimDbContext> options)
        : IdentityDbContext<TestAppUser, IdentityRole, string, CustomClaim, IdentityUserRole<string>, IdentityUserLogin<string>,
            IdentityRoleClaim<string>, IdentityUserToken<string>>(options);

    private sealed class RecordingStores : AuthEndpointsStores
    {
        public Type? User { get; private set; }

        public override void Register<TUser>(IServiceCollection services, IdentityBuilder identity) => User = typeof(TUser);
    }

    private sealed class TypeNameOrder : IComparer<Type>
    {
        public static readonly TypeNameOrder Instance = new();

        public int Compare(Type? x, Type? y) => string.CompareOrdinal(x?.FullName, y?.FullName);
    }
}
