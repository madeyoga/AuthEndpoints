using AuthEndpoints.SignIn;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Passkey;

/// <summary>
/// Two-factor authentication after a passkey, when <see cref="AuthEndpointsPasskeyOptions.SkipTwoFactor"/> is false.
/// The assertion step returns <c>401 RequiresTwoFactor</c> with a <c>twoFactorTicket</c>. The client sends the ticket
/// back with an authenticator or recovery code, and this class runs the same checks as password two-factor sign-in.
/// One mechanism serves cookie, Identity bearer, and JWT sign-ins.
/// </summary>
internal static class PasskeyTwoFactorSignIn
{
    public const string InvalidRequestTitle = "Invalid Request";
    public const string CredentialAndTicketDetail = "Send credentialJson or twoFactorTicket, not both.";
    public const string TicketWithoutCodeDetail = "A twoFactorTicket must be sent with twoFactorCode or twoFactorRecoveryCode.";
    public const string CodeWithoutTicketDetail = "twoFactorCode and twoFactorRecoveryCode are sent with twoFactorTicket.";
    public const string BothCodesDetail = "Send twoFactorCode or twoFactorRecoveryCode, not both.";

    public static bool SkipTwoFactor(HttpContext httpContext)
    {
        return httpContext.RequestServices.GetService<IOptions<AuthEndpointsPasskeyOptions>>()?.Value.SkipTwoFactor != false;
    }

    /// <summary>
    /// Returns the <c>401 RequiresTwoFactor</c> challenge for a verified passkey assertion, or null when sign-in can
    /// finish now: <c>SkipTwoFactor</c> is on, the user has two-factor authentication off, or this is an application
    /// cookie sign-in from a browser the user chose to remember.
    /// </summary>
    public static async Task<IResult?> ChallengeIfRequiredAsync<TUser>(
        HttpContext httpContext,
        SignInManager<TUser> signInManager,
        TUser user,
        bool? useCookies,
        bool? useSessionCookies)
        where TUser : class
    {
        if (SkipTwoFactor(httpContext) || !await signInManager.IsTwoFactorEnabledAsync(user))
        {
            return null;
        }

        var completerName = SignInCompletion.PasskeyCompleterName(httpContext);
        if (TwoFactorSignInRules.UsesApplicationCookie(completerName, useCookies, useSessionCookies)
            && await signInManager.IsTwoFactorClientRememberedAsync(user))
        {
            return null;
        }

        // Without a security stamp a ticket could not be voided early (password reset, 2FA off, passkey removed),
        // so a store without one cannot finish passkey sign-in for a user with 2FA on.
        var userManager = signInManager.UserManager;
        if (!userManager.SupportsUserSecurityStamp)
        {
            return InvalidCredentials();
        }

        var stamp = await userManager.GetSecurityStampAsync(user);
        var ticket = Tickets(httpContext).Create<TUser>(
            await userManager.GetUserIdAsync(user),
            stamp,
            useCookies,
            useSessionCookies);

        return TwoFactorSignInRules.RequiresTwoFactor(
            includeExtension: string.Equals(completerName, SignInCompleters.Jwt, StringComparison.Ordinal),
            ticket);
    }

    /// <summary>
    /// The second step: <c>{ twoFactorTicket, twoFactorCode }</c> or <c>{ twoFactorTicket, twoFactorRecoveryCode }</c>.
    /// Same order as password two-factor sign-in: lockout, then the code (a wrong code counts toward lockout, a right
    /// one resets the count), then <c>CanSignInAsync</c>, then the completer. The session options come from the ticket.
    /// </summary>
    public static async Task<IResult> CompleteAsync<TUser>(
        HttpContext httpContext,
        PasskeyLoginRequest request,
        CancellationToken cancellationToken)
        where TUser : class
    {
        var services = httpContext.RequestServices;
        var userManager = services.GetRequiredService<UserManager<TUser>>();
        var signInManager = services.GetRequiredService<SignInManager<TUser>>();

        var ticket = Tickets(httpContext).Read<TUser>(request.TwoFactorTicket);
        if (ticket is null || !userManager.SupportsUserSecurityStamp)
        {
            return InvalidCredentials();
        }

        var user = await userManager.FindByIdAsync(ticket.UserId);
        if (user is null)
        {
            return InvalidCredentials();
        }

        var stamp = await userManager.GetSecurityStampAsync(user);
        if (!PasskeyTwoFactorTickets.StampMatches(ticket, stamp))
        {
            return InvalidCredentials();
        }

        if (userManager.SupportsUserLockout && await userManager.IsLockedOutAsync(user))
        {
            return InvalidCredentials();
        }

        var usedAuthenticator = false;
        if (!string.IsNullOrEmpty(request.TwoFactorCode))
        {
            var valid = await userManager.VerifyTwoFactorTokenAsync(
                user,
                userManager.Options.Tokens.AuthenticatorTokenProvider,
                request.TwoFactorCode);
            if (!valid)
            {
                await RecordAccessFailedAsync(userManager, user);
                return InvalidCredentials();
            }

            usedAuthenticator = true;
        }
        else
        {
            var redeemed = await userManager.RedeemTwoFactorRecoveryCodeAsync(user, request.TwoFactorRecoveryCode!);
            if (!redeemed.Succeeded)
            {
                await RecordAccessFailedAsync(userManager, user);
                return InvalidCredentials();
            }
        }

        if (userManager.SupportsUserLockout)
        {
            await userManager.ResetAccessFailedCountAsync(user);
        }

        if (!await signInManager.CanSignInAsync(user))
        {
            return InvalidCredentials();
        }

        var completerName = SignInCompletion.PasskeyCompleterName(httpContext);
        var rememberClient = usedAuthenticator
            && TwoFactorSignInRules.UsesApplicationCookie(completerName, ticket.UseCookies, ticket.UseSessionCookies)
            && TwoFactorSignInRules.IsPersistent(completerName, ticket.UseCookies, ticket.UseSessionCookies);

        return await SignInCompletion.CompletePasskeyAsync(
            httpContext,
            user,
            PasskeySignInKind.Login,
            credentialId: null,
            ticket.UseCookies,
            ticket.UseSessionCookies,
            usedTwoFactor: true,
            rememberTwoFactorClient: rememberClient,
            cancellationToken);
    }

    /// <summary>The body checks for <c>POST /passkeys/login</c>. Returns a 400 problem, or null when the body is well formed.</summary>
    public static IResult? ValidateBody(PasskeyLoginRequest request)
    {
        var hasCredential = !string.IsNullOrEmpty(request.CredentialJson);
        var hasTicket = !string.IsNullOrEmpty(request.TwoFactorTicket);
        var hasAuthenticatorCode = !string.IsNullOrEmpty(request.TwoFactorCode);
        var hasRecoveryCode = !string.IsNullOrEmpty(request.TwoFactorRecoveryCode);
        var hasCode = hasAuthenticatorCode || hasRecoveryCode;

        if (hasCredential && hasTicket)
        {
            return InvalidRequest(CredentialAndTicketDetail);
        }

        if (hasTicket && !hasCode)
        {
            return InvalidRequest(TicketWithoutCodeDetail);
        }

        if (!hasTicket && hasCode)
        {
            return InvalidRequest(CodeWithoutTicketDetail);
        }

        if (hasAuthenticatorCode && hasRecoveryCode)
        {
            return InvalidRequest(BothCodesDetail);
        }

        return null;
    }

    private static PasskeyTwoFactorTickets Tickets(HttpContext httpContext)
    {
        var services = httpContext.RequestServices;
        return services.GetService<PasskeyTwoFactorTickets>()
            ?? new PasskeyTwoFactorTickets(
                services.GetRequiredService<IDataProtectionProvider>(),
                services.GetService<TimeProvider>() ?? TimeProvider.System);
    }

    private static async Task RecordAccessFailedAsync<TUser>(UserManager<TUser> userManager, TUser user)
        where TUser : class
    {
        if (userManager.SupportsUserLockout)
        {
            await userManager.AccessFailedAsync(user);
        }
    }

    private static IResult InvalidRequest(string detail)
    {
        return TypedResults.Problem(
            title: InvalidRequestTitle,
            detail: detail,
            statusCode: StatusCodes.Status400BadRequest);
    }

    private static IResult InvalidCredentials()
    {
        return TypedResults.Problem(
            title: "Unauthorized",
            detail: "Invalid credentials.",
            statusCode: StatusCodes.Status401Unauthorized);
    }
}
