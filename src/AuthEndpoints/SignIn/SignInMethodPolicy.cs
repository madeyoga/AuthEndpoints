namespace AuthEndpoints.SignIn;

/// <summary>
/// Facts for the last-sign-in-method check.
/// Email code counts only when email-code sign-in routes are mapped and the email is confirmed.
/// </summary>
internal readonly record struct SignInMethodFacts(
    bool HasPassword,
    int PasskeyCount,
    int ExternalLoginCount,
    bool EmailCodeSignInMapped,
    bool EmailConfirmed);

/// <summary>
/// A user keeps at least one sign-in method after a passkey delete, an external unlink, or a password removal.
/// Methods are a password, each passkey, each external login, and email code.
/// </summary>
internal static class SignInMethodPolicy
{
    /// <summary>Whether the user has at least one sign-in method.</summary>
    internal static bool HasAny(SignInMethodFacts facts) =>
        (facts.HasPassword ? 1 : 0)
        + facts.PasskeyCount
        + facts.ExternalLoginCount
        + (facts.EmailCodeSignInMapped && facts.EmailConfirmed ? 1 : 0) >= 1;

    internal static bool CanRemove(SignInMethodFacts facts, SignInMethod removing)
    {
        var emailCode = facts.EmailCodeSignInMapped && facts.EmailConfirmed ? 1 : 0;
        var password = facts.HasPassword ? 1 : 0;

        if (removing == SignInMethod.Passkey)
        {
            if (facts.PasskeyCount < 1)
            {
                return false;
            }

            return password + (facts.PasskeyCount - 1) + facts.ExternalLoginCount + emailCode >= 1;
        }

        if (removing == SignInMethod.Password)
        {
            if (!facts.HasPassword)
            {
                return false;
            }

            return facts.PasskeyCount + facts.ExternalLoginCount + emailCode >= 1;
        }

        if (removing == SignInMethod.External)
        {
            if (facts.ExternalLoginCount < 1)
            {
                return false;
            }

            return password + facts.PasskeyCount + (facts.ExternalLoginCount - 1) + emailCode >= 1;
        }

        return false;
    }
}
