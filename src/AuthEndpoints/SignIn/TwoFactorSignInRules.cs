using Microsoft.AspNetCore.Http;

namespace AuthEndpoints.SignIn;

/// <summary>
/// The two-factor rules password and passkey sign-in share: when the application cookie is the scheme being issued
/// (so a remembered browser counts), when that cookie is persistent (so the browser can be remembered), and the
/// <c>401 RequiresTwoFactor</c> problem.
/// </summary>
internal static class TwoFactorSignInRules
{
    public const string RequiresTwoFactorTitle = "RequiresTwoFactor";
    public const string RequiresTwoFactorDetail = "Two-factor authentication is required.";

    public static bool UsesApplicationCookie(string completerName, bool? useCookies, bool? useSessionCookies)
    {
        if (string.Equals(completerName, SignInCompleters.Cookie, StringComparison.Ordinal))
        {
            return true;
        }

        if (string.Equals(completerName, SignInCompleters.IdentityBearer, StringComparison.Ordinal))
        {
            return useCookies == true || useSessionCookies == true;
        }

        return false;
    }

    public static bool IsPersistent(string completerName, bool? useCookies, bool? useSessionCookies)
    {
        if (string.Equals(completerName, SignInCompleters.Cookie, StringComparison.Ordinal))
        {
            return useSessionCookies == false;
        }

        return useCookies == true && useSessionCookies != true;
    }

    /// <summary>
    /// <c>401 RequiresTwoFactor</c>. <paramref name="includeExtension"/> adds <c>requiresTwoFactor: true</c> (JWT).
    /// <paramref name="twoFactorTicket"/>, when set, adds the passkey <c>twoFactorTicket</c>.
    /// </summary>
    public static IResult RequiresTwoFactor(bool includeExtension, string? twoFactorTicket = null)
    {
        Dictionary<string, object?>? extensions = null;
        if (includeExtension)
        {
            extensions = new() { ["requiresTwoFactor"] = true };
        }

        if (twoFactorTicket is not null)
        {
            extensions ??= new();
            extensions["twoFactorTicket"] = twoFactorTicket;
        }

        return TypedResults.Problem(
            title: RequiresTwoFactorTitle,
            detail: RequiresTwoFactorDetail,
            statusCode: StatusCodes.Status401Unauthorized,
            extensions: extensions);
    }
}
