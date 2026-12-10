using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.SignIn;

/// <summary>
/// RFC 8176 <c>amr</c> values the built-in cookie and Identity bearer completers put on the session, so host apps and
/// the OpenIddict add-on can read how the user signed in. The values match what <c>AuthEndpoints.OpenIddict</c> issues.
/// </summary>
internal static class AuthenticationMethodReferences
{
    public const string ClaimType = "amr";
    public const string Password = "pwd";
    public const string OneTimePassword = "otp";
    public const string MultiFactor = "mfa";
    public const string ProofOfPossession = "pop";

    /// <summary>Not in RFC 8176. Used by Microsoft Entra ID, and by the OpenIddict add-on, for a federated sign-in.</summary>
    public const string Federated = "fed";

    /// <summary>
    /// The values for a sign-in. A password writes a single <c>pwd</c>, or <c>mfa</c> after a second factor, as Identity's
    /// own <c>PasswordSignInAsync</c> and <c>TwoFactorSignInAsync</c> do. A passkey is <c>pop</c>, plus <c>mfa</c> only when
    /// Identity requires user verification (the .NET default): Identity then rejects any assertion without a PIN or
    /// biometric check, so the key and that check are two factors. Identity does not report the flag per ceremony, so
    /// with <c>preferred</c> a passkey is <c>pop</c> alone, unless the sign-in also took an authenticator or recovery code
    /// (<see cref="SignInCompletionContext.UsedTwoFactor"/>), which adds <c>mfa</c>. Which check it was (PIN, fingerprint) is not known, so
    /// <c>pin</c> and <c>fpt</c> are never claimed.
    /// </summary>
    public static Claim[] For(SignInCompletionContext context, IOptions<IdentityPasskeyOptions>? passkeyOptions)
    {
        string[] values = context.Method switch
        {
            SignInMethod.Password => [context.UsedTwoFactor ? MultiFactor : Password],
            SignInMethod.Passkey when context.UsedTwoFactor || UserVerificationRequired(passkeyOptions)
                => [ProofOfPossession, MultiFactor],
            SignInMethod.Passkey => [ProofOfPossession],
            SignInMethod.EmailCode => [OneTimePassword],
            SignInMethod.External => [Federated],
            _ => [],
        };

        return values.Select(value => new Claim(ClaimType, value)).ToArray();
    }

    public static bool UserVerificationRequired(IOptions<IdentityPasskeyOptions>? options)
        => string.Equals(options?.Value.UserVerificationRequirement, "required", StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// Identity's security stamp check rebuilds the cookie principal from the user and drops <c>amr</c>.
/// The session is the same, so how the user signed in still holds: copy the values over.
/// </summary>
internal sealed class KeepAuthenticationMethodsOnRefresh : IPostConfigureOptions<SecurityStampValidatorOptions>
{
    public void PostConfigure(string? name, SecurityStampValidatorOptions options)
    {
        var previous = options.OnRefreshingPrincipal;
        options.OnRefreshingPrincipal = context =>
        {
            if (context.NewPrincipal?.Identity is ClaimsIdentity identity
                && context.CurrentPrincipal is { } current
                && !identity.HasClaim(claim => claim.Type == AuthenticationMethodReferences.ClaimType))
            {
                foreach (var claim in current.FindAll(AuthenticationMethodReferences.ClaimType))
                {
                    identity.AddClaim(new Claim(claim.Type, claim.Value, claim.ValueType, claim.Issuer));
                }
            }

            return previous?.Invoke(context) ?? Task.CompletedTask;
        };
    }
}
