using AuthEndpoints.External.OAuth;
using AuthEndpoints.Identity;
using AuthEndpoints.Passkey;
using AuthEndpoints.ReAuth;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;

namespace AuthEndpoints.Tests;

/// <summary>
/// #409: the ReAuth security stamp check is closed over the user type by the generic <c>Add…&lt;TUser&gt;</c> calls,
/// not by finding a <c>UserManager&lt;TUser&gt;</c> registration and calling <c>MakeGenericType</c>. Hosts that only
/// call the non-generic building blocks still get the <c>UserManager&lt;TUser&gt;</c> lookup.
/// </summary>
public class ReAuthSecurityStampRegistrationTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_generic_call_names_the_user_type_whether_it_comes_before_or_after_the_scheme(bool schemeFirst)
    {
        var builder = NewBuilder();
        if (schemeFirst)
        {
            builder.Services.AddReAuthScheme();
        }

        builder.Services.AddAuthEndpointsIdentity<TestAppUser>().AddEntityFrameworkStores<TestDbContext>();
        if (!schemeFirst)
        {
            builder.Services.AddReAuthScheme();
        }

        Assert.IsType<ReAuthSecurityStamp<TestAppUser>>(Resolve(builder));
    }

    [Fact]
    public void The_builder_external_and_passkey_calls_register_the_user_type_once()
    {
        var builder = NewBuilder();
        builder.Services.AddAuthEndpoints<TestAppUser, string>().AddEntityFrameworkStores<TestDbContext>().AddPassword().AddPasskeys();
        builder.Services.AddExternalAuthEndpoints<TestAppUser>();
        builder.Services.AddPasskeyEndpoints<TestAppUser>();

        Assert.Single(builder.Services, descriptor => descriptor.ServiceType == typeof(ReAuthUserType));
        Assert.IsType<ReAuthSecurityStamp<TestAppUser>>(Resolve(builder));
    }

    // Before, any second UserManager<TUser> made the check fail, even when AuthEndpoints was registered for one user type.
    [Fact]
    public void Another_UserManager_does_not_change_the_user_type_a_generic_call_named()
    {
        var builder = NewBuilder();
        builder.Services.AddAuthEndpointsIdentity<TestAppUser>().AddEntityFrameworkStores<TestDbContext>();
        builder.Services.AddIdentityCore<OtherUser>();
        builder.Services.AddReAuthScheme();

        Assert.IsType<ReAuthSecurityStamp<TestAppUser>>(Resolve(builder));
    }

    [Fact]
    public void Two_user_types_are_named_when_ReAuth_checks_the_stamp()
    {
        var builder = NewBuilder();
        builder.Services.AddAuthEndpointsIdentity<TestAppUser>().AddEntityFrameworkStores<TestDbContext>();
        builder.Services.AddPasskeyEndpoints<OtherUser>();

        var ex = Assert.Throws<InvalidOperationException>(() => Resolve(builder));
        Assert.Equal(
            "ReAuth checks the security stamp of one user type, but AuthEndpoints was registered for TestAppUser and OtherUser.",
            ex.Message);
    }

    [Fact]
    public void Building_blocks_alone_use_the_one_UserManager_registration()
    {
        var builder = NewBuilder();
        builder.Services.AddIdentityCore<TestAppUser>().AddEntityFrameworkStores<TestDbContext>();
        builder.Services.AddAccountManagementEndpoints();

        Assert.DoesNotContain(builder.Services, descriptor => descriptor.ServiceType == typeof(ReAuthUserType));
        Assert.IsType<ReAuthSecurityStamp<TestAppUser>>(Resolve(builder));
    }

    [Fact]
    public void Building_blocks_alone_with_two_UserManagers_still_fail()
    {
        var builder = NewBuilder();
        builder.Services.AddIdentityCore<TestAppUser>().AddEntityFrameworkStores<TestDbContext>();
        builder.Services.AddIdentityCore<OtherUser>();
        builder.Services.AddReAuthScheme();

        var ex = Assert.Throws<InvalidOperationException>(() => Resolve(builder));
        Assert.Equal("ReAuth requires exactly one UserManager<TUser> registration to check the security stamp.", ex.Message);
    }

    private static IReAuthSecurityStamp Resolve(WebApplicationBuilder builder)
    {
        using var app = builder.Build();
        using var scope = app.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<IReAuthSecurityStamp>();
    }

    private static WebApplicationBuilder NewBuilder()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer();
        var databaseName = "reauth-stamp-" + Guid.NewGuid().ToString("N");
        builder.Services.AddDbContext<TestDbContext>(o => o.UseInMemoryDatabase(databaseName));
        return builder;
    }

    public class OtherUser : IdentityUser<Guid>
    {
    }
}
