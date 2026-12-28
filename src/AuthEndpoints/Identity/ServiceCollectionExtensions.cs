using System.Security.Claims;
using System.Threading.RateLimiting;
using AuthEndpoints.ReAuth;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Identity;

internal sealed class LoginRateLimitMarker;
internal sealed class AccountAbuseRateLimitMarker;
internal sealed class ConfirmIdentityRateLimitMarker;
internal sealed class ConfirmIdentityEmailCodeRateLimitMarker;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers password, cookie-session, and account-management services
    /// (ReAuth schemes, rate-limit policies, authorization, and antiforgery).
    /// Hosts must also call <c>UseRateLimiter()</c> in the pipeline for policies to take effect.
    /// For passkeys, also call <c>AddPasskeyEndpoints&lt;TUser&gt;</c>.
    /// </summary>
    public static IServiceCollection AddCookieAuthEndpoints(this IServiceCollection services)
    {
        services.AddPasswordEndpoints();
        services.AddCookieSessionEndpoints();
        services.AddAccountManagementEndpoints();
        return services;
    }

    /// <summary>
    /// Registers password, bearer-session, and account-management services
    /// (ReAuth schemes, rate-limit policies, authorization, and antiforgery).
    /// Hosts must also call <c>UseRateLimiter()</c> in the pipeline for policies to take effect.
    /// </summary>
    public static IServiceCollection AddBearerAuthEndpoints(this IServiceCollection services)
    {
        services.AddPasswordEndpoints();
        services.AddBearerSessionEndpoints();
        services.AddAccountManagementEndpoints();
        return services;
    }

    /// <summary>
    /// Registers Identity endpoint rate-limit policies (login, account abuse, confirm identity).
    /// Hosts must also call <c>UseRateLimiter()</c> in the pipeline for policies to take effect.
    /// </summary>
    public static IServiceCollection AddIdentityEndpointRateLimiting(this IServiceCollection services)
    {
        services.AddLoginRateLimiting();
        services.AddAccountAbuseRateLimiting();
        services.AddConfirmIdentityRateLimiting();
        return services;
    }

    /// <summary>
    /// Registers the login rate-limit policy (<see cref="AuthEndpointsConstants.LoginPolicy"/>).
    /// Safe to call multiple times. Hosts must call <c>UseRateLimiter()</c> for the policy to apply.
    /// </summary>
    public static IServiceCollection AddLoginRateLimiting(this IServiceCollection services)
    {
        if (services.Any(d => d.ServiceType == typeof(LoginRateLimitMarker)))
        {
            return services;
        }

        services.AddSingleton<LoginRateLimitMarker>();

        services.AddRateLimiter(options =>
        {
            options.AddPolicy(AuthEndpointsConstants.LoginPolicy, context =>
            {
                var key = context.Connection.RemoteIpAddress?.ToString() ?? "anon";

                return RateLimitPartition.GetTokenBucketLimiter(key, _ => new TokenBucketRateLimiterOptions
                {
                    TokenLimit = 10,
                    TokensPerPeriod = 2,
                    ReplenishmentPeriod = TimeSpan.FromSeconds(10),
                    QueueLimit = 0,
                    AutoReplenishment = true
                });
            });

            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        });

        return services;
    }

    /// <summary>
    /// Registers the account-abuse rate-limit policy (<see cref="AuthEndpointsConstants.AccountAbusePolicy"/>).
    /// Safe to call multiple times. Hosts must call <c>UseRateLimiter()</c> for the policy to apply.
    /// </summary>
    public static IServiceCollection AddAccountAbuseRateLimiting(this IServiceCollection services)
    {
        if (services.Any(d => d.ServiceType == typeof(AccountAbuseRateLimitMarker)))
        {
            return services;
        }

        services.AddSingleton<AccountAbuseRateLimitMarker>();
        // MapConfirmEmailEndpoints needs only this call, so it also brings the routes' JSON metadata.
        services.AddAuthEndpointsJson();

        services.AddRateLimiter(options =>
        {
            options.AddPolicy(AuthEndpointsConstants.AccountAbusePolicy, context =>
            {
                var key = context.Connection.RemoteIpAddress?.ToString() ?? "anon";

                return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 10,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0
                });
            });

            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        });

        return services;
    }

    /// <summary>
    /// Registers the confirm-identity rate-limit policy (<see cref="AuthEndpointsConstants.ConfirmIdentityPolicy"/>).
    /// Safe to call multiple times. Hosts must call <c>UseRateLimiter()</c> for the policy to apply.
    /// </summary>
    public static IServiceCollection AddConfirmIdentityRateLimiting(this IServiceCollection services)
    {
        if (services.Any(d => d.ServiceType == typeof(ConfirmIdentityRateLimitMarker)))
        {
            return services;
        }

        services.AddSingleton<ConfirmIdentityRateLimitMarker>();

        services.AddRateLimiter(options =>
        {
            options.AddPolicy(AuthEndpointsConstants.ConfirmIdentityPolicy, context =>
            {
                var key = context.Connection.RemoteIpAddress?.ToString() ?? "anon";

                return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 20,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0
                });
            });

            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        });

        return services;
    }

    /// <summary>
    /// Registers <see cref="AuthEndpointsConstants.ConfirmIdentityEmailCodePolicy"/>:
    /// 3 requests per minute, partitioned by the signed-in user id (client IP when the user id is absent).
    /// Safe to call multiple times. Hosts must call <c>UseRateLimiter()</c> for the policy to apply.
    /// </summary>
    public static IServiceCollection AddConfirmIdentityEmailCodeRateLimiting(this IServiceCollection services)
    {
        if (services.Any(d => d.ServiceType == typeof(ConfirmIdentityEmailCodeRateLimitMarker)))
        {
            return services;
        }

        services.AddSingleton<ConfirmIdentityEmailCodeRateLimitMarker>();

        services.AddRateLimiter(options =>
        {
            options.AddPolicy(AuthEndpointsConstants.ConfirmIdentityEmailCodePolicy, context =>
            {
                var claimType = context.RequestServices.GetService<IOptions<IdentityOptions>>()?.Value
                    .ClaimsIdentity.UserIdClaimType
                    ?? ClaimTypes.NameIdentifier;
                var userId = context.User.FindFirst(claimType)?.Value;
                if (string.IsNullOrEmpty(userId))
                {
                    userId = context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value
                        ?? context.User.FindFirst("sub")?.Value;
                }

                var key = string.IsNullOrEmpty(userId)
                    ? "ip:" + (context.Connection.RemoteIpAddress?.ToString() ?? "anon")
                    : "user:" + userId;

                return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 3,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0
                });
            });

            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        });

        return services;
    }
}
