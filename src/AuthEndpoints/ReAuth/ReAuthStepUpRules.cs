using AuthEndpoints.EmailCode;
using AuthEndpoints.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.ReAuth;

/// <summary>The proof fields a <c>confirmIdentity</c> body carries.</summary>
[Flags]
internal enum ReAuthProofKinds
{
    None = 0,
    Password = 1,
    TwoFactorCode = 2,
    TwoFactorRecoveryCode = 4,
    Passkey = 8,
    EmailCode = 16,
}

/// <summary>What the account can prove with. Read once per request by <see cref="ReAuthFactors.ReadAsync{TUser}"/>.</summary>
/// <param name="HasPassword">The account has a password.</param>
/// <param name="TwoFactorEnabled">Authenticator two-factor authentication is on.</param>
/// <param name="RecoveryCodesLeft">Unused recovery codes.</param>
/// <param name="PasskeyCount">Stored passkeys.</param>
/// <param name="EmailCodeReady">
/// A step-up code can be sent to this account: email-code send is registered (which needs a real sender outside
/// Development), <c>EmailCode.ReAuth.Enabled</c> is true, and the account has a confirmed, valid email.
/// </param>
internal readonly record struct ReAuthFactors(
    bool HasPassword,
    bool TwoFactorEnabled,
    int RecoveryCodesLeft,
    int PasskeyCount,
    bool EmailCodeReady)
{
    public bool HasPasskey => PasskeyCount > 0;

    /// <param name="countRecoveryCodes">
    /// Read <see cref="RecoveryCodesLeft"/>. Only <c>authMethods</c> needs it: <see cref="ReAuthStepUpRules.Decide"/>
    /// and <see cref="ReAuthStepUpRules.AcceptsEmailCode"/> do not depend on it.
    /// </param>
    public static async Task<ReAuthFactors> ReadAsync<TUser>(
        IServiceProvider services,
        UserManager<TUser> userManager,
        TUser user,
        bool countRecoveryCodes = true)
        where TUser : class
    {
        var twoFactor = userManager.SupportsUserTwoFactor && await userManager.GetTwoFactorEnabledAsync(user);
        return new ReAuthFactors(
            HasPassword: userManager.SupportsUserPassword && await userManager.HasPasswordAsync(user),
            TwoFactorEnabled: twoFactor,
            RecoveryCodesLeft: countRecoveryCodes && twoFactor && userManager.SupportsUserTwoFactorRecoveryCodes
                ? await userManager.CountRecoveryCodesAsync(user)
                : 0,
            PasskeyCount: userManager.SupportsUserPasskey ? (await userManager.GetPasskeysAsync(user)).Count : 0,
            EmailCodeReady: await EmailCodeReAuthGate.HasUsableEmailAsync(services, userManager, user));
    }
}

internal enum ReAuthProofOutcome
{
    /// <summary>Verify the proofs in the body.</summary>
    Verify,

    /// <summary>The body does not have a shape <c>confirmIdentity</c> takes. <c>400</c> with a plain message.</summary>
    Malformed,

    /// <summary>A shape the policy does not accept for this account. <c>400 ProofNotAccepted</c>, no lockout count.</summary>
    NotAccepted,
}

/// <summary>
/// Every step-up decision: which proofs an account may use (<c>acceptedProofs</c> in <c>GET /manage/authMethods</c>),
/// whether a <c>confirmIdentity</c> body is accepted, and whether a step-up email code may be sent.
/// <c>authMethods</c>, <c>confirmIdentity</c>, and <c>confirmIdentity/emailCode/send</c> all read this one object, so the
/// list a client renders is the list the server accepts. Its shape is the future <c>IReAuthProofPolicy</c>:
/// the account's factors in, a decision and the accepted proofs out.
/// </summary>
internal sealed class ReAuthStepUpRules
{
    public const string PasswordProof = "password";
    public const string TwoFactorCodeProof = "twoFactorCode";
    public const string RecoveryCodeProof = "twoFactorRecoveryCode";
    public const string PasskeyProof = "passkey";
    public const string EmailCodeProof = "emailCode";
    public const string PasswordAndEmailCodeProof = "password+emailCode";
    public const string PasskeyAndEmailCodeProof = "passkey+emailCode";

    private readonly IOptions<AuthEndpointsReAuthOptions> _options;

    public ReAuthStepUpRules(IOptions<AuthEndpointsReAuthOptions> options)
    {
        _options = options;
    }

    public ReAuthProofPolicy Policy => _options.Value.ProofPolicy;

    /// <summary>The proofs <c>confirmIdentity</c> accepts for this account, strongest first.</summary>
    public IReadOnlyList<string> AcceptedProofs(in ReAuthFactors factors)
    {
        var accepted = new List<string>(4);
        if (Policy == ReAuthProofPolicy.StrongestAvailable)
        {
            if (factors.HasPasskey || factors.TwoFactorEnabled)
            {
                // Passkey and/or 2FA: the passkey (user verification required) or a fresh authenticator code.
                // A password alone and a recovery code are not accepted.
                Add(accepted, factors.HasPasskey, PasskeyProof);
                Add(accepted, factors.TwoFactorEnabled, TwoFactorCodeProof);
                Add(accepted, PasswordAndEmailCodeFallback(factors), PasswordAndEmailCodeProof);
                return accepted;
            }

            Add(accepted, factors.HasPassword, PasswordProof);
            Add(accepted, EmailCodeAlone(factors), EmailCodeProof);
            return accepted;
        }

        // AnyFactor: each factor the account has, as before ProofPolicy existed.
        Add(accepted, factors.HasPasskey, PasskeyProof);
        Add(accepted, factors.TwoFactorEnabled, TwoFactorCodeProof);
        Add(accepted, factors.HasPassword, PasswordProof);
        Add(accepted, EmailCodeAlone(factors), EmailCodeProof);
        Add(accepted, factors.TwoFactorEnabled && factors.RecoveryCodesLeft > 0, RecoveryCodeProof);
        return accepted;
    }

    /// <summary>Decides what to do with the proof fields of one <c>confirmIdentity</c> body.</summary>
    public ReAuthProofOutcome Decide(in ReAuthFactors factors, ReAuthProofKinds presented)
    {
        if (Policy != ReAuthProofPolicy.StrongestAvailable)
        {
            // AnyFactor keeps the old contract: exactly one proof, each checked against the account.
            return IsSingle(presented) ? ReAuthProofOutcome.Verify : ReAuthProofOutcome.Malformed;
        }

        var name = ProofName(presented);
        if (name is null)
        {
            return ReAuthProofOutcome.Malformed;
        }

        return AcceptedProofs(factors).Contains(name) ? ReAuthProofOutcome.Verify : ReAuthProofOutcome.NotAccepted;
    }

    /// <summary>
    /// Whether <c>POST /confirmIdentity/emailCode/send</c> sends a code: email code is accepted alone or in a pair.
    /// </summary>
    public bool AcceptsEmailCode(in ReAuthFactors factors)
    {
        foreach (var proof in AcceptedProofs(factors))
        {
            if (proof == EmailCodeProof || proof.EndsWith("+" + EmailCodeProof, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The message for a body with no proof, or a combination no policy takes.</summary>
    public string MalformedMessage => Policy == ReAuthProofPolicy.StrongestAvailable
        ? "Provide exactly one of Password, TwoFactorCode, CredentialJson, or EmailCode, or Password with EmailCode when acceptedProofs in GET /manage/authMethods lists password+emailCode."
        : "Provide exactly one of Password, TwoFactorCode, TwoFactorRecoveryCode, CredentialJson, or EmailCode.";

    /// <summary>
    /// The email code alone proves only an account that has nothing else: no password, no 2FA, and no passkey.
    /// A hijacked session plus the inbox must not step up an account that has a stronger factor.
    /// </summary>
    private static bool EmailCodeAlone(in ReAuthFactors factors)
        => factors.EmailCodeReady && !factors.HasPassword && !factors.TwoFactorEnabled && !factors.HasPasskey;

    /// <summary>
    /// A passkey account without 2FA that lost its passkey device: the password plus an emailed code, in one request.
    /// </summary>
    private bool PasswordAndEmailCodeFallback(in ReAuthFactors factors)
        => _options.Value.AllowEmailCodeFallbacks
            && factors.EmailCodeReady
            && factors.HasPasskey
            && factors.HasPassword
            && !factors.TwoFactorEnabled;

    private static string? ProofName(ReAuthProofKinds presented) => presented switch
    {
        ReAuthProofKinds.Password => PasswordProof,
        ReAuthProofKinds.TwoFactorCode => TwoFactorCodeProof,
        ReAuthProofKinds.TwoFactorRecoveryCode => RecoveryCodeProof,
        ReAuthProofKinds.Passkey => PasskeyProof,
        ReAuthProofKinds.EmailCode => EmailCodeProof,
        ReAuthProofKinds.Password | ReAuthProofKinds.EmailCode => PasswordAndEmailCodeProof,
        // A passkey assertion without user verification plus an email code (issue #6) needs the UV flag of the
        // ceremony, which Identity 10 does not report. Never accepted, so it is answered as ProofNotAccepted.
        ReAuthProofKinds.Passkey | ReAuthProofKinds.EmailCode => PasskeyAndEmailCodeProof,
        _ => null,
    };

    private static bool IsSingle(ReAuthProofKinds presented)
        => presented != ReAuthProofKinds.None && (presented & (presented - 1)) == 0;

    private static void Add(List<string> accepted, bool condition, string proof)
    {
        if (condition)
        {
            accepted.Add(proof);
        }
    }
}
