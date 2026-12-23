using System.Security.Claims;
using AuthEndpoints.SignIn;

namespace AuthEndpoints.Tests;

public class SignInUserIdTests
{
    [Fact]
    public void GetRequiredUserId_ClaimPresent_ReturnsId()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "user-123")]));

        var userId = SignInUserId.GetRequiredUserId(principal);

        Assert.Equal("user-123", userId);
    }

    [Fact]
    public void GetRequiredUserId_ClaimMissing_ThrowsWithGuidanceMessage()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity());

        var ex = Assert.Throws<InvalidOperationException>(
            () => SignInUserId.GetRequiredUserId(principal));

        Assert.Equal(
            "The claims principal created for the user has no NameIdentifier claim. " +
            "Check that a custom IUserClaimsPrincipalFactory keeps the user id claim.",
            ex.Message);
    }
}
