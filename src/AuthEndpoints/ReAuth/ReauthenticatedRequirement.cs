using System.Security.Claims;
using AuthEndpoints.Identity;
using AuthEndpoints.Sessions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.ReAuth;

internal sealed class ReauthenticatedRequirement : IAuthorizationRequirement;

internal sealed class ReauthenticatedHandler : AuthorizationHandler<ReauthenticatedRequirement>
{
    private static readonly string[] ReAuthSchemes =
    [
        AuthEndpointsConstants.ReAuthScheme,
        AuthEndpointsConstants.ReAuthBearerScheme,
    ];

    private readonly IOptions<IdentityOptions> _identityOptions;

    public ReauthenticatedHandler(IOptions<IdentityOptions> identityOptions)
    {
        _identityOptions = identityOptions;
    }

    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        ReauthenticatedRequirement requirement)
    {
        if (context.Resource is not HttpContext httpContext)
        {
            return;
        }

        if (!IsPrimaryPrincipal(context.User))
        {
            return;
        }

        var userIdClaimType = _identityOptions.Value.ClaimsIdentity.UserIdClaimType;
        var primaryUserId = context.User.FindFirst(userIdClaimType)?.Value;
        if (string.IsNullOrEmpty(primaryUserId))
        {
            return;
        }

        var reauthPrincipal = await FindMatchingReauthAsync(httpContext, userIdClaimType, primaryUserId);
        if (reauthPrincipal is null)
        {
            return;
        }

        if (!SameSession(context.User, reauthPrincipal))
        {
            return;
        }

        if (!await UserStillMatchesAsync(httpContext, context.User, reauthPrincipal))
        {
            return;
        }

        context.Succeed(requirement);
    }

    /// <summary>
    /// A proof is for the session that confirmed it. With active sessions on, each sign-in carries <c>ae_sid</c> and the
    /// proof copies it, so a proof leaked from one session does not work in another session of the same user.
    /// Without active sessions neither carries one, and this passes.
    /// </summary>
    internal static bool SameSession(ClaimsPrincipal signedInUser, ClaimsPrincipal reauthPrincipal)
        => string.Equals(
            signedInUser.FindFirst(ActiveSessionRequest.ClaimType)?.Value,
            reauthPrincipal.FindFirst(ActiveSessionRequest.ClaimType)?.Value,
            StringComparison.Ordinal);

    /// <summary>
    /// The proof's security stamp is still the user's, and the account is not locked out now.
    /// Lockout does not rotate the stamp, so it is checked when the proof is used, not only when it was issued.
    /// </summary>
    private async Task<bool> UserStillMatchesAsync(
        HttpContext httpContext,
        ClaimsPrincipal signedInUser,
        ClaimsPrincipal reauthPrincipal)
    {
        var stamps = httpContext.RequestServices.GetRequiredService<IReAuthSecurityStamp>();
        var state = await stamps.GetStateAsync(signedInUser);
        if (state is null || state.LockedOut)
        {
            return false;
        }

        if (!stamps.SupportsUserSecurityStamp)
        {
            return true;
        }

        var stampClaimType = _identityOptions.Value.ClaimsIdentity.SecurityStampClaimType;
        var proofStamp = reauthPrincipal.FindFirst(stampClaimType)?.Value;
        return !string.IsNullOrEmpty(proofStamp)
            && !string.IsNullOrEmpty(state.Stamp)
            && string.Equals(proofStamp, state.Stamp, StringComparison.Ordinal);
    }

    private static async Task<ClaimsPrincipal?> FindMatchingReauthAsync(
        HttpContext httpContext,
        string userIdClaimType,
        string primaryUserId)
    {
        var schemeProvider = httpContext.RequestServices.GetRequiredService<IAuthenticationSchemeProvider>();
        foreach (var scheme in ReAuthSchemes)
        {
            if (await schemeProvider.GetSchemeAsync(scheme) is null)
            {
                continue;
            }

            var result = await httpContext.AuthenticateAsync(scheme);
            if (result.Succeeded && IsMatchingReauth(result.Principal, userIdClaimType, primaryUserId))
            {
                return result.Principal;
            }
        }

        return null;
    }

    private static bool IsMatchingReauth(ClaimsPrincipal? principal, string userIdClaimType, string primaryUserId)
    {
        if (principal?.HasClaim("Reauth", "true") != true)
        {
            return false;
        }

        var reauthUserId = principal.FindFirst(userIdClaimType)?.Value;
        return !string.IsNullOrEmpty(reauthUserId)
            && string.Equals(reauthUserId, primaryUserId, StringComparison.Ordinal);
    }

    private static bool IsPrimaryPrincipal(ClaimsPrincipal? principal)
    {
        if (principal is null)
        {
            return false;
        }

        foreach (var identity in principal.Identities)
        {
            if (!identity.IsAuthenticated)
            {
                continue;
            }

            if (SignInSchemes.IsPrimaryIdentity(identity))
            {
                return true;
            }
        }

        return false;
    }
}
