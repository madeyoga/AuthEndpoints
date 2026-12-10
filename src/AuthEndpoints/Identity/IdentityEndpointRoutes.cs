using System.Security.Claims;
using AuthEndpoints.EmailCode;
using AuthEndpoints.ReAuth;
using AuthEndpoints.Sessions;
using AuthEndpoints.SignIn;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace AuthEndpoints.Identity;

internal static class IdentityEndpointRoutes
{
    public static void MapRegister<TUser>(IEndpointRouteBuilder endpoints, string confirmEmailEndpointName, string mapMethod)
        where TUser : class, new()
    {
        endpoints.MapPost("/register", (
            PasswordRegisterRequest registration,
            HttpContext context,
            IServiceProvider sp) => IdentityApiEndpoints<TUser>.Register(registration, context, sp, confirmEmailEndpointName))
            .WithSummary("Registers a new user account.")
            .WithDescription("Creates a new user and sends a confirmation email. An email that is already registered returns the same empty 200 and emails that owner.")
            .RequireRateLimiting(AuthEndpointsConstants.AccountAbusePolicy)
            .Track(endpoints, mapMethod);
    }

    public static void MapPasswordLogin<TUser>(
        IEndpointRouteBuilder endpoints,
        string completer,
        string mapMethod)
        where TUser : class, new()
    {
        SignInCompleterMap.EnsureSelected<TUser>(endpoints, completer, mapMethod);
        endpoints.MapPost("/login", (
                [FromBody] PasswordLoginRequest loginRequest,
                [FromQuery] bool? useCookies,
                [FromQuery] bool? useSessionCookies,
                HttpContext httpContext) => PasswordCompleterSignIn<TUser>.Handle(
                    loginRequest,
                    useCookies,
                    useSessionCookies,
                    httpContext,
                    completer))
            .RequireRateLimiting(AuthEndpointsConstants.LoginPolicy)
            .WithMetadata(new SignInCompleterSelection(completer))
            .Track(endpoints, mapMethod);
        PasswordSignInMap.Mark(endpoints.ServiceProvider);
    }

    public static void MapForgotPassword<TUser>(IEndpointRouteBuilder endpoints, string mapMethod)
        where TUser : class, new()
    {
        endpoints.MapPost("/forgotPassword", IdentityApiEndpoints<TUser>.ForgotPassword)
            .WithSummary("Sends a password reset email to the user.")
            .RequireRateLimiting(AuthEndpointsConstants.AccountAbusePolicy)
            .Track(endpoints, mapMethod);
    }

    public static void MapResetPassword<TUser>(IEndpointRouteBuilder endpoints, string mapMethod)
        where TUser : class, new()
    {
        endpoints.MapPost("/resetPassword", IdentityApiEndpoints<TUser>.ResetPassword)
            .WithSummary("Resets the user's password using the provided token.")
            .RequireRateLimiting(AuthEndpointsConstants.AccountAbusePolicy)
            .Track(endpoints, mapMethod);
    }

    public static IEndpointConventionBuilder MapConfirmEmail<TUser>(IEndpointRouteBuilder endpoints, string confirmEmailEndpointName, string mapMethod)
        where TUser : class, new()
    {
        // Map on the caller's builder. A nested group would land in a later data source, so
        // confirm and resend would follow forgot and reset instead of the 3.3.0 order.
        var confirm = endpoints.MapGet("/confirmEmail", IdentityApiEndpoints<TUser>.ConfirmEmail)
            .WithSummary("Confirms a user's email address.")
            .WithName(confirmEmailEndpointName)
            .Track(endpoints, mapMethod);

        var resend = endpoints.MapPost("/resendConfirmationEmail", (
            ConfirmationEmailRequest resendRequest,
            ClaimsPrincipal claimsPrincipal,
            HttpContext context,
            IServiceProvider sp) => IdentityApiEndpoints<TUser>.ResendConfirmationEmail(
                resendRequest,
                claimsPrincipal,
                context,
                sp,
                confirmEmailEndpointName))
            .WithSummary("Resends the confirmation email for the signed-in account.")
            .RequireAuthEndpointsUser()
            .RequireAntiforgery()
            .RequireRateLimiting(AuthEndpointsConstants.AccountAbusePolicy)
            .Track(endpoints, mapMethod);

        return new CompositeEndpointConventionBuilder(confirm, resend);
    }

    public static void MapConfirmIdentity<TUser>(IEndpointRouteBuilder endpoints, bool requireAntiforgery, string mapMethod)
        where TUser : class, new()
    {
        var confirm = endpoints.MapPost("/confirmIdentity", ReAuthEndpoints<TUser>.ConfirmIdentity)
            .WithSummary("Confirm the user's identity and issue short-lived reauthentication credentials.")
            .WithDescription("""
                Provide exactly one proof: Password, TwoFactorCode, TwoFactorRecoveryCode, CredentialJson (passkey assertion), or EmailCode.
                On success, returns reauthToken for the X-AuthEndpoints-Reauth header.
                Cookie sign-ins also receive a temporary AuthEndpoints.ReAuth cookie.
                A caller authenticated with Authorization: Bearer receives the token only.
                Both carry the user's security stamp and share ReAuth.Lifetime (default 5 minutes).
                """)
            .RequireAuthEndpointsUser()
            .RequireRateLimiting(AuthEndpointsConstants.ConfirmIdentityPolicy);

        if (requireAntiforgery)
        {
            confirm.RequireAntiforgery();
        }

        confirm.Track(endpoints, mapMethod);
    }

    public static void MapEmailCodeReAuthSend<TUser>(IEndpointRouteBuilder endpoints, bool requireAntiforgery, string mapMethod)
        where TUser : class, new()
    {
        // Send owns this route and AuthEndpoints.ConfirmIdentity.EmailCode.
        // Sign-in shares the store, and it does not register that policy.
        if (!AuthEndpointsFeatures.For(endpoints).EmailCode.CanConfirmIdentity)
        {
            SkippedRoutes.Log(endpoints, SkippedRoutes.EmailCodeConfirmIdentity);
            return;
        }

        var send = endpoints.MapPost("/confirmIdentity/emailCode/send", ReAuthEndpoints<TUser>.SendEmailCode)
            .WithSummary("Send an email code that confirms the signed-in user's identity.")
            .WithDescription("""
                No body. Sends a code to the signed-in user's current confirmed email when email-code step-up is available.
                Returns expiresInSeconds and resendAfterSeconds. Does not sign the user in.
                """)
            .RequireAuthEndpointsUser()
            .RequireRateLimiting(AuthEndpointsConstants.ConfirmIdentityEmailCodePolicy);

        if (requireAntiforgery)
        {
            send.RequireAntiforgery();
        }

        send.Track(endpoints, mapMethod);
    }

    public static void MapPasskeyOptions<TUser>(IEndpointRouteBuilder endpoints, bool requireAntiforgery, string mapMethod)
        where TUser : class, new()
    {
        var passkeyOptions = endpoints.MapPost("/confirmIdentity/passkeyOptions", ReAuthEndpoints<TUser>.PasskeyOptions)
            .WithSummary("Generate WebAuthn request options for reauthentication with a passkey.")
            .WithDescription("Scoped to the currently signed-in user (no username query).")
            .RequireAuthEndpointsUser()
            .RequireRateLimiting(AuthEndpointsConstants.ConfirmIdentityPolicy);

        if (requireAntiforgery)
        {
            passkeyOptions.RequireAntiforgery();
        }

        passkeyOptions.Track(endpoints, mapMethod);
    }

    public static void MapAuthMethods<TUser>(IEndpointRouteBuilder endpoints, string mapMethod)
        where TUser : class, new()
    {
        var manage = endpoints.MapGroup("/manage").RequireAuthEndpointsUser();
        // UserManager<TUser> is resolved in the body, so the request delegate generator can compile the endpoint.
        manage.MapGet("/authMethods", (
                ClaimsPrincipal principal,
                IServiceProvider services) =>
                    ReAuthEndpoints<TUser>.AuthMethods(principal, services.GetRequiredService<UserManager<TUser>>(), services))
            .WithSummary("List available step-up / reauthentication methods for the current user.")
            .Track(endpoints, mapMethod);
    }

    public static void MapManageInfoAndTwoFactor<TUser>(IEndpointRouteBuilder endpoints, string confirmEmailEndpointName, string mapMethod)
        where TUser : class, new()
    {
        var accountGroup = endpoints.MapGroup("/manage").RequireAuthEndpointsUser();

        accountGroup.MapGet("/2fa", IdentityApiEndpoints<TUser>.TwoFactorStatus)
            .WithSummary("Get two-factor authentication status.")
            .Track(endpoints, mapMethod);
        accountGroup.MapPost("/2fa", (
            ClaimsPrincipal claimsPrincipal,
            [FromBody] TwoFactorSettingsRequest tfaRequest,
            HttpContext context,
            IServiceProvider sp) => IdentityApiEndpoints<TUser>.ManageTwoFactor(claimsPrincipal, tfaRequest, sp, context))
            .WithSummary("Enables or disables two-factor authentication.")
            .WithDescription("""
                Changes that rotate the security stamp renew the caller's ReAuth proof with its original expiry.
                A ReAuth cookie is reissued. A proof sent in X-AuthEndpoints-Reauth comes back renewed in the X-AuthEndpoints-Reauth response header.
                """)
            .RequireAntiforgery()
            .RequireReauth()
            .Track(endpoints, mapMethod);
        accountGroup.MapPost("/2fa/recovery", (
            ClaimsPrincipal claimsPrincipal,
            [FromBody] AuthenticatorRecoveryRequest request,
            HttpContext context) => AuthenticatorRecoveryEndpoints<TUser>.Start(claimsPrincipal, request, context))
            .WithSummary("Spend a recovery code to start replacing a lost authenticator.")
            .WithDescription("""
                Takes one recovery code and returns a short recoveryGrant plus a new sharedKey to enroll.
                The current authenticator keeps working until POST /manage/2fa/recovery/complete succeeds.
                The grant only replaces the authenticator, for this user and session, and is not a ReAuth proof.
                A wrong code counts toward lockout. Needs no ReAuth proof.
                """)
            .RequireAntiforgery()
            .RequireRateLimiting(AuthEndpointsConstants.ConfirmIdentityPolicy)
            .Track(endpoints, mapMethod);
        accountGroup.MapPost("/2fa/recovery/complete", (
            ClaimsPrincipal claimsPrincipal,
            [FromBody] AuthenticatorRecoveryCompleteRequest request,
            HttpContext context) => AuthenticatorRecoveryEndpoints<TUser>.Complete(claimsPrincipal, request, context))
            .WithSummary("Finish replacing the authenticator with a code from the new one.")
            .WithDescription("""
                Takes the recoveryGrant and a twoFactorCode from the new authenticator.
                Stores the new key, returns new recovery codes, and rotates the security stamp, which ends the grant
                and the account's other sessions. The caller stays signed in.
                """)
            .RequireAntiforgery()
            .RequireRateLimiting(AuthEndpointsConstants.ConfirmIdentityPolicy)
            .Track(endpoints, mapMethod);
        accountGroup.MapGet("/info", IdentityApiEndpoints<TUser>.ManageInfoGet)
            .Track(endpoints, mapMethod);
        accountGroup.MapPost("/info", (
            ClaimsPrincipal claimsPrincipal,
            AccountInfoRequest infoRequest,
            HttpContext context,
            IServiceProvider sp) => IdentityApiEndpoints<TUser>.ManageInfoPost(
                claimsPrincipal,
                infoRequest,
                context,
                sp,
                confirmEmailEndpointName))
            .WithSummary("Updates the current user account information.")
            .RequireAntiforgery()
            .RequireReauth()
            .Track(endpoints, mapMethod);
    }

    public static void MapSetPassword<TUser>(IEndpointRouteBuilder endpoints, string mapMethod)
        where TUser : class, new()
    {
        var accountGroup = endpoints.MapGroup("/manage").RequireAuthEndpointsUser();
        accountGroup.MapPost("/password", IdentityApiEndpoints<TUser>.SetPassword)
            .WithSummary("Sets a password when the account has none.")
            .WithDescription("""
                Requires a signed-in user, antiforgery, and a ReAuth proof.
                Rate-limited with the account-abuse policy.
                Returns 404 when password sign-in is not mapped.
                Returns 400 when the account already has a password. Change an existing password with POST /manage/info.
                Sends a security email and rotates the security stamp.
                """)
            .RequireAntiforgery()
            .RequireReauth()
            .RequireRateLimiting(AuthEndpointsConstants.AccountAbusePolicy)
            .WithMetadata(SetPasswordEndpointMetadata.Instance)
            .Track(endpoints, mapMethod);
        accountGroup.MapDelete("/password", IdentityApiEndpoints<TUser>.RemovePassword)
            .WithSummary("Removes the password so the account signs in another way, such as with a passkey.")
            .WithDescription("""
                Requires a signed-in user, antiforgery, and a ReAuth proof.
                Rate-limited with the account-abuse policy.
                Returns 404 when password sign-in is not mapped.
                Returns 400 NoPassword when the account has no password, and 400 LastSignInMethod when the password is
                its only sign-in method. Passkeys, external logins, and email code (when mapped and the email is confirmed) count.
                Sends a security email and rotates the security stamp. The caller stays signed in; other sessions end.
                """)
            .RequireAntiforgery()
            .RequireReauth()
            .RequireRateLimiting(AuthEndpointsConstants.AccountAbusePolicy)
            .WithMetadata(SetPasswordEndpointMetadata.Instance)
            .Track(endpoints, mapMethod);
    }

    public static void MapCookieSession<TUser>(IEndpointRouteBuilder endpoints, string mapMethod)
        where TUser : class, new()
    {
        endpoints.MapPost("/logout", IdentityApiEndpoints<TUser>.Logout)
            .WithSummary("Clear cookies and logout user")
            .RequireAuthorization()
            .RequireAntiforgery()
            .Track(endpoints, mapMethod);

        endpoints.MapGet("/csrfToken", IdentityApiEndpoints<TUser>.GetAntiforgeryToken)
            .Track(endpoints, mapMethod);
    }

    public static void MapBearerSession<TUser>(IEndpointRouteBuilder endpoints, string mapMethod)
        where TUser : class, new()
    {
        endpoints.MapPost("/refresh", IdentityApiEndpoints<TUser>.Refresh)
            .WithMetadata(IdentityBearerEndpointMarker.Instance)
            .Track(endpoints, mapMethod);

        endpoints.MapPost("/logout", IdentityApiEndpoints<TUser>.Logout)
            .WithSummary("Clear cookies and logout user")
            .RequireAuthorization()
            .Track(endpoints, mapMethod);
    }
}
