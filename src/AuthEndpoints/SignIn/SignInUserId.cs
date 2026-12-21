using System.Security.Claims;

namespace AuthEndpoints.SignIn;

internal static class SignInUserId
{
    public static string GetRequiredUserId(ClaimsPrincipal principal)
    {
        return principal.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? throw new InvalidOperationException(
                "The claims principal created for the user has no NameIdentifier claim. " +
                "Check that a custom IUserClaimsPrincipalFactory keeps the user id claim.");
    }
}
