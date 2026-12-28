using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthEndpoints.OpenIddict;

/// <summary>
/// Whether the signed-in session at authorize and approve still carries the user's current security stamp.
/// A session issued before a stamp change must not create a grant, even before the cookie's own stamp check runs.
/// </summary>
internal interface IOAuthSessionStampCheck
{
    /// <summary>
    /// <see langword="false"/> when <paramref name="principal"/> has a security-stamp claim that differs from the user's
    /// current stamp. A principal without the claim, or a store without stamps, passes.
    /// </summary>
    ValueTask<bool> IsCurrentAsync(ClaimsPrincipal? principal, string userId, CancellationToken cancellationToken);
}

internal sealed class IdentityOAuthSessionStampCheck<TUser>(UserManager<TUser> users) : IOAuthSessionStampCheck
    where TUser : class
{
    public async ValueTask<bool> IsCurrentAsync(ClaimsPrincipal? principal, string userId, CancellationToken cancellationToken)
    {
        var sessionStamp = principal?.FindFirst(users.Options.ClaimsIdentity.SecurityStampClaimType)?.Value;
        if (sessionStamp is null || !users.SupportsUserSecurityStamp)
        {
            return true;
        }

        var user = await users.FindByIdAsync(userId);
        return user is not null
            && string.Equals(sessionStamp, await users.GetSecurityStampAsync(user), StringComparison.Ordinal);
    }
}

internal static class OAuthSessionStamp
{
    public static ValueTask<bool> IsCurrentAsync(
        IServiceProvider services, ClaimsPrincipal? principal, string userId, CancellationToken cancellationToken)
        => services.GetService<IOAuthSessionStampCheck>() is { } check
            ? check.IsCurrentAsync(principal, userId, cancellationToken)
            : ValueTask.FromResult(true);
}
