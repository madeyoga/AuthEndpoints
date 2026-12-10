using System.Threading;
using AuthEndpoints.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthEndpoints;

internal sealed class AuthEndpointsReAuthOptionsValidator : IValidateOptions<AuthEndpointsReAuthOptions>
{
    internal static readonly TimeSpan MinimumLifetime = TimeSpan.FromMinutes(1);
    internal static readonly TimeSpan MaximumLifetime = TimeSpan.FromMinutes(60);

    private readonly IOptions<IdentityPasskeyOptions>? _passkeyOptions;

    public AuthEndpointsReAuthOptionsValidator()
    {
    }

    public AuthEndpointsReAuthOptionsValidator(IOptions<IdentityPasskeyOptions> passkeyOptions)
    {
        _passkeyOptions = passkeyOptions;
    }

    public ValidateOptionsResult Validate(string? name, AuthEndpointsReAuthOptions options)
    {
        var lifetime = ValidateLifetime(options.Lifetime);
        if (lifetime.Failed)
        {
            return lifetime;
        }

        if (!Enum.IsDefined(options.ProofPolicy))
        {
            return ValidateOptionsResult.Fail(
                $"AuthEndpoints: ReAuth.ProofPolicy has no value {(int)options.ProofPolicy}. Use AnyFactor or StrongestAvailable.");
        }

        return ValidateProofPolicy(options.ProofPolicy, _passkeyOptions?.Value.UserVerificationRequirement);
    }

    /// <summary>
    /// StrongestAvailable makes a passkey the only proof some accounts send, so the passkey must prove the owner
    /// (user verification), not only possession. Identity applies one requirement to every passkey ceremony and does not
    /// report whether an assertion had user verification, so the only way to require it for step-up is to require it
    /// everywhere. That is the .NET default.
    /// </summary>
    internal static ValidateOptionsResult ValidateProofPolicy(ReAuthProofPolicy policy, string? userVerificationRequirement)
    {
        if (policy == ReAuthProofPolicy.StrongestAvailable
            && !string.Equals(userVerificationRequirement, "required", StringComparison.OrdinalIgnoreCase))
        {
            return ValidateOptionsResult.Fail(
                "AuthEndpoints: ReAuth.ProofPolicy StrongestAvailable needs IdentityPasskeyOptions.UserVerificationRequirement " +
                $"= \"required\" (the .NET default), but it is \"{userVerificationRequirement ?? "null (preferred)"}\". " +
                "Without it, a touch on a security key with no PIN would be the account's whole step-up proof.");
        }

        return ValidateOptionsResult.Success;
    }

    internal static ValidateOptionsResult ValidateLifetime(TimeSpan lifetime)
    {
        if (lifetime == Timeout.InfiniteTimeSpan)
        {
            return ValidateOptionsResult.Fail(
                "AuthEndpoints: ReAuth.Lifetime cannot be InfiniteTimeSpan.");
        }

        if (lifetime <= TimeSpan.Zero)
        {
            return ValidateOptionsResult.Fail(
                "AuthEndpoints: ReAuth.Lifetime must be greater than zero.");
        }

        if (lifetime < MinimumLifetime)
        {
            return ValidateOptionsResult.Fail(
                "AuthEndpoints: ReAuth.Lifetime must be at least 1 minute.");
        }

        if (lifetime > MaximumLifetime)
        {
            return ValidateOptionsResult.Fail(
                "AuthEndpoints: ReAuth.Lifetime must be at most 60 minutes.");
        }

        return ValidateOptionsResult.Success;
    }
}

/// <summary>
/// Logs, once at startup, the account types that StrongestAvailable leaves with a single way to step up.
/// </summary>
internal sealed class ReAuthProofPolicyStartup : IHostedService
{
    private readonly IServiceProvider _services;
    private readonly ILogger _logger;

    public ReAuthProofPolicyStartup(IServiceProvider services, ILoggerFactory loggerFactory)
    {
        _services = services;
        _logger = loggerFactory.CreateLogger(AuthEndpointsModules.LogCategory);
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (Warning(_services) is { } warning)
        {
            _logger.LogWarning("{Warning}", warning);
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    internal static string? Warning(IServiceProvider services)
    {
        var options = services.GetRequiredService<IOptions<AuthEndpointsReAuthOptions>>().Value;
        if (options.ProofPolicy != ReAuthProofPolicy.StrongestAvailable)
        {
            return null;
        }

        const string Effect =
            "A passkey account without two-factor authentication can then step up only with its passkey. " +
            "A user who lost the passkey device cannot add a new passkey, change the email, or revoke sessions until they turn on 2FA from another signed-in device or recover the account.";
        if (!options.AllowEmailCodeFallbacks)
        {
            return "ReAuth.ProofPolicy is StrongestAvailable and AllowEmailCodeFallbacks is false. " + Effect;
        }

        if (!AuthEndpointsFeatures.For(services).EmailCode.CanConfirmIdentity)
        {
            return "ReAuth.ProofPolicy is StrongestAvailable, but email-code send is not registered, so the password+emailCode fallback is off. " + Effect +
                " Call AddEmailCodeSendEndpoints, AddEmailCodeEndpoints, or .AddEmailCode() to offer the fallback.";
        }

        return null;
    }
}
