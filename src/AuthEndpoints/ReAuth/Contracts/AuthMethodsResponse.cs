namespace AuthEndpoints.ReAuth;

public sealed record AuthMethodsResponse(
    bool Password,
    bool Authenticator,
    bool RecoveryCodes,
    bool Passkeys,
    int PasskeyCount,
    bool EmailCode)
{
    /// <summary>
    /// The proofs <c>POST /confirmIdentity</c> accepts for this account under the host's
    /// <c>AuthEndpointsReAuthOptions.ProofPolicy</c>, strongest first. Values: <c>passkey</c>, <c>twoFactorCode</c>,
    /// <c>password+emailCode</c> (both fields in one request), <c>password</c>, <c>emailCode</c>,
    /// <c>twoFactorRecoveryCode</c>. Render only these. Empty when the account has no usable proof.
    /// </summary>
    public IReadOnlyList<string> AcceptedProofs { get; init; } = [];
}
