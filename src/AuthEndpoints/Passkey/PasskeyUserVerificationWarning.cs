using System.Runtime.CompilerServices;
using AuthEndpoints.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Passkey;

/// <summary>
/// Logs one startup warning when passkey sign-in is mapped, <see cref="AuthEndpointsPasskeyOptions.SkipTwoFactor"/>
/// is true, and <see cref="IdentityPasskeyOptions.UserVerificationRequirement"/> is not <c>required</c>. Passkey
/// sign-in then skips two-factor authentication for an assertion that may lack user verification, which is one factor.
/// A warning only: the host chose that setting.
/// </summary>
internal static class PasskeyUserVerificationWarning
{
    public const string Required = "required";

    // One warning per application, however many prefixes map passkey sign-in.
    private static readonly ConditionalWeakTable<IServiceProvider, object> Logged = new();

    public static void LogOnce(IEndpointRouteBuilder endpoints)
    {
        var services = endpoints.ServiceProvider;
        if (!ShouldWarn(services, out var requirement) || !Logged.TryAdd(services, new object()))
        {
            return;
        }

        services.GetService<ILoggerFactory>()
            ?.CreateLogger(AuthEndpointsModules.LogCategory)
            .LogWarning(
                "Passkey sign-in skips two-factor authentication (AuthEndpointsPasskeyOptions.SkipTwoFactor is true), but IdentityPasskeyOptions.UserVerificationRequirement is '{UserVerificationRequirement}', not 'required'. A passkey assertion without user verification is one factor, so a user with two-factor authentication on can sign in with the passkey alone. Keep UserVerificationRequirement 'required', or set SkipTwoFactor to false.",
                requirement ?? "(null)");
    }

    internal static bool ShouldWarn(IServiceProvider services, out string? requirement)
    {
        requirement = services.GetService<IOptions<IdentityPasskeyOptions>>()?.Value.UserVerificationRequirement;
        var skipTwoFactor = services.GetService<IOptions<AuthEndpointsPasskeyOptions>>()?.Value.SkipTwoFactor != false;
        return skipTwoFactor && !string.Equals(requirement, Required, StringComparison.OrdinalIgnoreCase);
    }
}
