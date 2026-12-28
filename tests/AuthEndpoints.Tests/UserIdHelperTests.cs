using AuthEndpoints.Jwt;
using AuthEndpoints.Passkey;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthEndpoints.Tests;

public class UserIdHelperTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CreateUserIdString_StringOrGuidKey_ReturnsGuidShapedId(bool guidKey)
    {
        var userType = guidKey ? typeof(IdentityUser<Guid>) : typeof(IdentityUser);
        var userId = UserIdHelper.CreateUserIdString(userType);

        Assert.True(Guid.TryParse(userId, out _), $"Expected a Guid-shaped id, got '{userId}'.");
    }

    [Fact]
    public void CreateUserIdString_LongKey_ThrowsNotSupported()
    {
        var ex = Assert.Throws<NotSupportedException>(
            () => UserIdHelper.CreateUserIdString(typeof(IdentityUser<long>)));

        Assert.Contains("string or Guid", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(false, "custom-string-key-id")]
    [InlineData(true, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")]
    public void CreateUserIdString_SupportedKey_UsesRegisteredFactory(bool guidKey, string expected)
    {
        var userType = guidKey ? typeof(IdentityUser<Guid>) : typeof(IdentityUser);
        var factory = new FixedPasskeyUserIdFactory(expected);

        var userId = UserIdHelper.CreateUserIdString(userType, factory);

        Assert.Equal(expected, userId);
    }

    [Fact]
    public void CreateUserIdString_LongKey_ThrowsEvenWhenFactoryIsRegistered()
    {
        var factory = new FixedPasskeyUserIdFactory("1");

        var ex = Assert.Throws<NotSupportedException>(
            () => UserIdHelper.CreateUserIdString(typeof(IdentityUser<long>), factory));

        Assert.Contains("string or Guid", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SetUserId_StringKey_AssignsId()
    {
        var user = new IdentityUser();

        UserIdHelper.SetUserId(user, "string-user-id");

        Assert.Equal("string-user-id", user.Id);
    }

    [Fact]
    public void SetUserId_GuidKey_AssignsId()
    {
        var user = new IdentityUser<Guid>();
        var id = Guid.Parse("11111111-2222-3333-4444-555555555555");

        UserIdHelper.SetUserId(user, id.ToString());

        Assert.Equal(id, user.Id);
    }

    // Only string and Guid keys can be chosen before CreateAsync, so SetUserId refuses others as CreateUserIdString does,
    // instead of converting with a TypeConverter.
    [Fact]
    public void SetUserId_LongKey_ThrowsNotSupported()
    {
        var ex = Assert.Throws<NotSupportedException>(() => UserIdHelper.SetUserId(new IdentityUser<long>(), "42"));

        Assert.Contains("string or Guid", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(typeof(NotAnIdentityUser), "NotAnIdentityUser")]
    [InlineData(typeof(string), "String")]
    public void FindKeyType_NotAnIdentityUser_NamesTheTypeAndTheRequirement(Type userType, string typeName)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => TypeHelper.FindKeyType(userType));

        Assert.Equal($"{typeName} must derive from IdentityUser<TKey> to use AuthEndpoints.", ex.Message);
    }

    [Fact]
    public void CreateUserIdString_NotAnIdentityUser_NamesTheTypeAndTheRequirement()
    {
        var ex = Assert.Throws<InvalidOperationException>(
            () => UserIdHelper.CreateUserIdString(typeof(NotAnIdentityUser)));

        Assert.Equal(NotAnIdentityUserMessage, ex.Message);
    }

    [Fact]
    public void SetUserId_NotAnIdentityUser_NamesTheTypeAndTheRequirement()
    {
        var ex = Assert.Throws<InvalidOperationException>(
            () => UserIdHelper.SetUserId(new NotAnIdentityUser(), "user-id"));

        Assert.Equal(NotAnIdentityUserMessage, ex.Message);
    }

    [Fact]
    public void AddJwtEndpoints_NotAnIdentityUser_NamesTheTypeAndTheRequirement()
    {
        var services = new ServiceCollection();

        var ex = Assert.Throws<InvalidOperationException>(
            () => services.AddAuthEndpointsEntityFrameworkStores<NotAnIdentityUser, TestDbContext>().AddJwtEndpoints<NotAnIdentityUser>(o =>
            {
                o.SigningOptions.SymmetricKey = "TestOnly_AuthEndpoints_Jwt_SigningKey_32chars!";
            }));

        Assert.Equal(NotAnIdentityUserMessage, ex.Message);
    }

    private const string NotAnIdentityUserMessage =
        "NotAnIdentityUser must derive from IdentityUser<TKey> to use AuthEndpoints.";

    private sealed class NotAnIdentityUser;

    private sealed class FixedPasskeyUserIdFactory(string userId) : IPasskeyUserIdFactory
    {
        public string CreateUserId() => userId;
    }
}
