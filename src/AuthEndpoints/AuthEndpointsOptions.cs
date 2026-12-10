namespace AuthEndpoints;

/// <summary>
/// Runtime settings shared by every AuthEndpoints route.
/// <c>AddAuthEndpoints</c> configures it. A host that composes building blocks sets it with
/// <c>services.Configure&lt;AuthEndpointsOptions&gt;</c>.
/// </summary>
public sealed class AuthEndpointsOptions
{
    /// <summary>SPA redirect after browser <c>GET</c> confirm-email.</summary>
    public EmailConfirmationOptions EmailConfirmation { get; set; } = new();

    /// <summary>
    /// When true (default), <c>AddAuthEndpoints</c> requires a real <c>IEmailSender&lt;TUser&gt;</c> in Production
    /// (not the Identity no-op). Development is not checked.
    /// </summary>
    public bool RequireEmailSenderInProduction { get; set; } = true;
}

public sealed class EmailConfirmationOptions
{
    /// <summary>
    /// Frontend URI after <c>GET</c> confirm-email (absolute <c>https://</c>, or a rooted path).
    /// Empty or null keeps the plain-text / 401 response.
    /// </summary>
    public string? ConfirmEmailRedirectUri { get; set; }

    /// <summary>
    /// Origins such as <c>https://app.example.com</c> allowed for an absolute <see cref="ConfirmEmailRedirectUri"/>.
    /// A rooted path does not need an entry.
    /// </summary>
    public IList<string> AllowedRedirectOrigins { get; set; } = new List<string>();
}

/// <summary>
/// Step-up (ReAuth) settings: the proof lifetime and which proofs <c>confirmIdentity</c> accepts.
/// The cookie and header <c>reauthToken</c> use <see cref="Lifetime"/> for the same confirm. The cookie is not persistent
/// and does not slide. Valid range: 1 minute through 60 minutes.
/// Set it with <c>services.Configure&lt;AuthEndpointsReAuthOptions&gt;</c>.
/// </summary>
public sealed class AuthEndpointsReAuthOptions
{
    /// <summary>
    /// How long a successful <c>confirmIdentity</c> stays valid.
    /// Default: 5 minutes. Applies to cookie <c>ExpireTimeSpan</c>,
    /// ticket <c>ExpiresUtc</c>, and <c>reauthToken</c> expiry.
    /// </summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Which proofs <c>POST /confirmIdentity</c> accepts. Default: <see cref="ReAuthProofPolicy.AnyFactor"/> in 5.x.
    /// The next major version changes the default to <see cref="ReAuthProofPolicy.StrongestAvailable"/>.
    /// <c>GET /manage/authMethods</c> lists the accepted proofs in <c>acceptedProofs</c> under either policy.
    /// </summary>
    public ReAuthProofPolicy ProofPolicy { get; set; } = ReAuthProofPolicy.AnyFactor;

    /// <summary>
    /// Under <see cref="ReAuthProofPolicy.StrongestAvailable"/>, lets a passkey account without two-factor
    /// authentication confirm with its password plus an emailed step-up code in one request, for a user who lost the
    /// passkey device. Default: <see langword="true"/>. Treated as <see langword="false"/> when email-code send is not
    /// registered (<c>AddEmailCodeSendEndpoints</c>, <c>AddEmailCodeEndpoints</c>, or <c>.AddEmailCode()</c>).
    /// Has no effect under <see cref="ReAuthProofPolicy.AnyFactor"/>, which accepts the password alone.
    /// </summary>
    public bool AllowEmailCodeFallbacks { get; set; } = true;
}

/// <summary>Which proofs <c>POST /confirmIdentity</c> accepts. See <see cref="AuthEndpointsReAuthOptions.ProofPolicy"/>.</summary>
public enum ReAuthProofPolicy
{
    /// <summary>
    /// Any one proof the account has: password, authenticator code, recovery code, passkey, or email code.
    /// The 5.x behavior. A password alone confirms an account that also has 2FA or a passkey.
    /// </summary>
    AnyFactor = 0,

    /// <summary>
    /// The strongest factor the account has. With a passkey or 2FA: the passkey (with user verification) or an
    /// authenticator code; a password alone and a recovery code are refused with <c>400 ProofNotAccepted</c>.
    /// A passkey account without 2FA may also send its password plus an emailed code
    /// (<see cref="AuthEndpointsReAuthOptions.AllowEmailCodeFallbacks"/>). Without either: the password, or the
    /// emailed code when the account has no password.
    /// </summary>
    StrongestAvailable = 1,
}

/// <summary>
/// Runtime settings for passkey sign-in (<c>POST /passkeys/login</c>).
/// <c>AddPasskeys</c> sets it from <see cref="PasskeyFeatureOptions"/>. A composed host sets it with
/// <c>services.Configure&lt;AuthEndpointsPasskeyOptions&gt;</c>.
/// </summary>
public sealed class AuthEndpointsPasskeyOptions
{
    /// <summary>
    /// When true (default), passkey sign-in does not ask for two-factor authentication, even when the user has it on.
    /// With user verification required (the Identity default), the passkey is already two factors.
    /// When false, a user with two-factor authentication on gets <c>401 RequiresTwoFactor</c> with a
    /// <c>twoFactorTicket</c>, and signs in by sending that ticket with an authenticator or recovery code.
    /// Passkey registration is unchanged: a new account has no second factor yet.
    /// </summary>
    public bool SkipTwoFactor { get; set; } = true;
}
