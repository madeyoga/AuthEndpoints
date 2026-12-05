// Portions of this file are derived from aspnetcore
// https://github.com/dotnet/aspnetcore/blob/main/src/Identity/Core/src/IdentityApiEndpointRouteBuilderExtensions.cs

using System.ComponentModel.DataAnnotations;
using System.Diagnostics;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using AuthEndpoints;
using AuthEndpoints.EmailCode;
using AuthEndpoints.ReAuth;
using AuthEndpoints.SignIn;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication.BearerToken;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.Data;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Identity;

public class IdentityApiEndpoints<TUser>
    where TUser : class, new()
{
    private static readonly EmailAddressAttribute _emailAddressAttribute = new();

    public static async Task<Results<Ok, ValidationProblem>> Register(
        [FromBody] RegisterRequest registration,
        HttpContext context,
        [FromServices] IServiceProvider sp,
        string confirmEmailEndpointName)
    {
        var userManager = sp.GetRequiredService<UserManager<TUser>>();

        if (!userManager.SupportsUserEmail)
        {
            throw new NotSupportedException($"{nameof(IdentityApiEndpoints<TUser>)} requires a user store with email support.");
        }

        var userStore = sp.GetRequiredService<IUserStore<TUser>>();
        var emailStore = (IUserEmailStore<TUser>)userStore;
        var email = registration.Email;

        if (string.IsNullOrEmpty(email) || !_emailAddressAttribute.IsValid(email))
        {
            return CreateValidationProblem(IdentityResult.Failed(userManager.ErrorDescriber.InvalidEmail(email)));
        }

        var user = new TUser();
        await userStore.SetUserNameAsync(user, email, CancellationToken.None);
        await emailStore.SetEmailAsync(user, email, CancellationToken.None);
        // Unknown email: CreateAsync hashes the password and inserts the user. The confirmation mail follows.
        // An existing email fails that insert, then matches the token work and emails the owner.
        var result = await userManager.CreateAsync(user, registration.Password);

        if (!result.Succeeded)
        {
            // Duplicate accounts look like a new registration: empty 200, no DuplicateUserName.
            // A password-rule failure still returns 400, and that body does not depend on whether the email exists.
            if (result.Errors.Any(e =>
                    e.Code is "DuplicateUserName" or "DuplicateEmail"))
            {
                var existing = await userManager.FindByEmailAsync(email);
                if (existing is not null)
                {
                    // Match the confirmation-token work the new-account branch does, then tell the owner.
                    _ = await userManager.GenerateEmailConfirmationTokenAsync(existing);
                    await NotifyRegistrationAttemptAsync(sp, existing, email, context.RequestAborted);
                }
                else
                {
                    // The username collided and this email is not an account. Mint a confirmation token anyway.
                    _ = await EnumerationPadding.CreateDecoyEmailConfirmationTokenAsync(
                        userManager,
                        userStore,
                        sp.GetRequiredService<IDataProtectionProvider>(),
                        email);
                }

                return TypedResults.Ok();
            }

            return CreateValidationProblem(result);
        }

        await SendConfirmationEmailAsync(user, userManager, context, email, confirmEmailEndpointName);
        return TypedResults.Ok();
    }

    public static async Task<Results<Ok<AccessTokenResponse>, EmptyHttpResult, ProblemHttpResult>> Login
        ([FromBody] LoginRequest login, [FromQuery] bool? useCookies, [FromQuery] bool? useSessionCookies, [FromServices] IServiceProvider sp)
    {
        var signInManager = sp.GetRequiredService<SignInManager<TUser>>();

        var useCookieScheme = (useCookies == true) || (useSessionCookies == true);
        var isPersistent = (useCookies == true) && (useSessionCookies != true);
        signInManager.AuthenticationScheme = useCookieScheme ? IdentityConstants.ApplicationScheme : IdentityConstants.BearerScheme;

        var result = await signInManager.PasswordSignInAsync(login.Email, login.Password, isPersistent, lockoutOnFailure: true);

        if (result.RequiresTwoFactor)
        {
            if (!string.IsNullOrEmpty(login.TwoFactorCode))
            {
                result = await signInManager.TwoFactorAuthenticatorSignInAsync(login.TwoFactorCode, isPersistent, rememberClient: isPersistent);
            }
            else if (!string.IsNullOrEmpty(login.TwoFactorRecoveryCode))
            {
                result = await signInManager.TwoFactorRecoveryCodeSignInAsync(login.TwoFactorRecoveryCode);
            }
        }

        if (!result.Succeeded)
        {
            return CreateLoginFailureResult(result);
        }

        return TypedResults.Empty;
    }

    public static async Task<Results<Ok<AccessTokenResponse>, EmptyHttpResult, ProblemHttpResult>> LoginCookie
        ([FromBody] LoginRequest login, [FromQuery] bool? useSessionCookies, [FromServices] IServiceProvider sp)
    {
        var signInManager = sp.GetRequiredService<SignInManager<TUser>>();

        var isPersistent = useSessionCookies == false;
        signInManager.AuthenticationScheme = IdentityConstants.ApplicationScheme;

        var result = await signInManager.PasswordSignInAsync(login.Email, login.Password, isPersistent, lockoutOnFailure: true);

        if (result.RequiresTwoFactor)
        {
            if (!string.IsNullOrEmpty(login.TwoFactorCode))
            {
                result = await signInManager.TwoFactorAuthenticatorSignInAsync(login.TwoFactorCode, isPersistent, rememberClient: isPersistent);
            }
            else if (!string.IsNullOrEmpty(login.TwoFactorRecoveryCode))
            {
                result = await signInManager.TwoFactorRecoveryCodeSignInAsync(login.TwoFactorRecoveryCode);
            }
        }

        if (!result.Succeeded)
        {
            return CreateLoginFailureResult(result);
        }

        return TypedResults.Empty;
    }

    public static async Task<Results<Ok<AccessTokenResponse>, UnauthorizedHttpResult, SignInHttpResult, ChallengeHttpResult>> Refresh
        ([FromBody] RefreshRequest refreshRequest, [FromServices] IServiceProvider sp)
    {
        var bearerTokenOptions = sp.GetRequiredService<IOptionsMonitor<BearerTokenOptions>>();
        var timeProvider = sp.GetRequiredService<TimeProvider>();
        var signInManager = sp.GetRequiredService<SignInManager<TUser>>();
        var refreshTokenProtector = bearerTokenOptions.Get(IdentityConstants.BearerScheme).RefreshTokenProtector;
        var refreshTicket = refreshTokenProtector.Unprotect(refreshRequest.RefreshToken);

        if (refreshTicket?.Properties?.ExpiresUtc is not { } expiresUtc ||
            timeProvider.GetUtcNow() >= expiresUtc ||
            await signInManager.ValidateSecurityStampAsync(refreshTicket.Principal) is not TUser user)
        {
            return TypedResults.Challenge();
        }

        var newPrincipal = await signInManager.CreateUserPrincipalAsync(user);
        return TypedResults.SignIn(newPrincipal, authenticationScheme: IdentityConstants.BearerScheme);
    }

    /// <summary>
    /// Signs out the application, external, two-factor, and ReAuth schemes.
    /// </summary>
    public static IResult Logout()
    {
        return Results.SignOut(authenticationSchemes:
        [
            IdentityConstants.ApplicationScheme,
            IdentityConstants.ExternalScheme,
            IdentityConstants.TwoFactorUserIdScheme,
            IdentityConstants.TwoFactorRememberMeScheme,
            AuthEndpointsConstants.ReAuthScheme
        ]);
    }

    public static IResult GetAntiforgeryToken(IAntiforgery forgeryService, HttpContext context)
    {
        var tokens = forgeryService.GetAndStoreTokens(context);

        return Results.Ok(new { CsrfToken = tokens.RequestToken });
    }

    public static async Task<Results<ContentHttpResult, UnauthorizedHttpResult, RedirectHttpResult>> ConfirmEmail(
        [FromQuery] string userId,
        [FromQuery] string code,
        [FromQuery] string? changedEmail,
        HttpContext context,
        [FromServices] IServiceProvider sp)
    {
        string? redirect = TryResolveConfirmEmailRedirect(sp, context);
        bool isChangeEmail = !string.IsNullOrEmpty(changedEmail);

        var userManager = sp.GetRequiredService<UserManager<TUser>>();
        if (await userManager.FindByIdAsync(userId) is not { } user)
        {
            return ConfirmEmailFailure(redirect, isChangeEmail);
        }

        try
        {
            code = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(code));
        }
        catch (FormatException)
        {
            return ConfirmEmailFailure(redirect, isChangeEmail);
        }

        IdentityResult result;

        if (string.IsNullOrEmpty(changedEmail))
        {
            result = await userManager.ConfirmEmailAsync(user, code);
        }
        else
        {
            // The address is also the sign-in name, so it must not already belong to another account. Lookups compare
            // normalized values, so this also refuses an address that only normalizes to another account's.
            if (await IsOwnedByAnotherUserAsync(userManager, user, changedEmail))
            {
                return ConfirmEmailFailure(redirect, isChangeEmail);
            }

            // As with Identity UI, email and user name are one and the same. So when we update the email,
            // we need to update the user name.
            result = await userManager.ChangeEmailAsync(user, changedEmail, code);

            if (result.Succeeded)
            {
                result = await userManager.SetUserNameAsync(user, changedEmail);
            }
        }

        if (!result.Succeeded)
        {
            return ConfirmEmailFailure(redirect, isChangeEmail);
        }

        if (redirect is not null)
        {
            return TypedResults.Redirect(ConfirmEmailRedirect.WithQuery(redirect, succeeded: true, isChangeEmail));
        }

        return TypedResults.Text("Thank you for confirming your email.");
    }

    private static async Task<bool> IsOwnedByAnotherUserAsync(UserManager<TUser> userManager, TUser user, string email)
    {
        var userId = await userManager.GetUserIdAsync(user);
        foreach (var owner in new[]
                 {
                     userManager.SupportsUserEmail ? await userManager.FindByEmailAsync(email) : null,
                     await userManager.FindByNameAsync(email),
                 })
        {
            if (owner is not null && !string.Equals(await userManager.GetUserIdAsync(owner), userId, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string? TryResolveConfirmEmailRedirect(IServiceProvider sp, HttpContext context)
    {
        AuthEndpointsOptions? options = sp.GetService<IOptions<AuthEndpointsOptions>>()?.Value;
        if (options is null)
        {
            return null;
        }

        bool allowHttp = sp.GetService<IHostEnvironment>()?.IsDevelopment() == true;
        return ConfirmEmailRedirect.TryResolve(
            options.EmailConfirmation.ConfirmEmailRedirectUri,
            ConfirmEmailRedirect.AsReadOnlyOrigins(options.EmailConfirmation.AllowedRedirectOrigins),
            allowHttp,
            context.Request.Scheme,
            context.Request.Host);
    }

    private static Results<ContentHttpResult, UnauthorizedHttpResult, RedirectHttpResult> ConfirmEmailFailure(
        string? redirect,
        bool isChangeEmail)
    {
        if (redirect is not null)
        {
            return TypedResults.Redirect(ConfirmEmailRedirect.WithQuery(redirect, succeeded: false, isChangeEmail));
        }

        return TypedResults.Unauthorized();
    }

    public static async Task<Ok> ResendConfirmationEmail(
        [FromBody] ResendConfirmationEmailRequest resendRequest,
        ClaimsPrincipal claimsPrincipal,
        HttpContext context,
        [FromServices] IServiceProvider sp,
        string confirmEmailEndpointName)
    {
        // The body email is ignored. A known address and an unknown address share this path,
        // so the status, body, and timing match. Only the signed-in account is mailed.
        var userManager = sp.GetRequiredService<UserManager<TUser>>();
        if (await userManager.GetUserAsync(claimsPrincipal) is not { } user)
        {
            PadUnknownResend(sp, resendRequest?.Email);
            return TypedResults.Ok();
        }

        var email = await userManager.GetEmailAsync(user);
        if (string.IsNullOrEmpty(email))
        {
            PadUnknownResend(sp, resendRequest?.Email);
            return TypedResults.Ok();
        }

        await SendConfirmationEmailAsync(user, userManager, context, email, confirmEmailEndpointName);
        return TypedResults.Ok();
    }

    private static void PadUnknownResend(IServiceProvider sp, string? email)
    {
        var dataProtection = sp.GetService<IDataProtectionProvider>();
        if (dataProtection is null)
        {
            return;
        }

        EnumerationPadding.Protect(dataProtection, string.IsNullOrEmpty(email) ? "unknown" : email);
    }

    public static async Task<Results<Ok, ValidationProblem>> ForgotPassword
        ([FromBody] ForgotPasswordRequest resetRequest, [FromServices] IServiceProvider sp)
    {
        var userManager = sp.GetRequiredService<UserManager<TUser>>();
        var email = resetRequest.Email;
        var user = string.IsNullOrEmpty(email) ? null : await userManager.FindByEmailAsync(email);
        var sendReset = user is not null && await userManager.IsEmailConfirmedAsync(user);

        // Unknown and unconfirmed addresses still mint a token so this branch matches a confirmed account.
        // The token is discarded unless the account exists and the email is confirmed.
        var dataProtection = sp.GetRequiredService<IDataProtectionProvider>();
        var code = user is not null
            ? await userManager.GeneratePasswordResetTokenAsync(user)
            : string.IsNullOrEmpty(email)
                ? EnumerationPadding.Protect(dataProtection, "unknown")
                : await EnumerationPadding.CreateDecoyPasswordResetTokenAsync(
                    userManager,
                    sp.GetRequiredService<IUserStore<TUser>>(),
                    dataProtection,
                    email);
        code = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(code));
        var encoded = HtmlEncoder.Default.Encode(code);
        if (sendReset)
        {
            var storedEmail = await userManager.GetEmailAsync(user!);
            if (!string.IsNullOrEmpty(storedEmail))
            {
                var emailSender = sp.GetRequiredService<IEmailSender<TUser>>();
                await emailSender.SendPasswordResetCodeAsync(user!, storedEmail, encoded);
            }
            else
            {
                EnumerationPadding.Protect(dataProtection, "unknown");
            }
        }

        // Don't reveal that the user does not exist or is not confirmed.
        return TypedResults.Ok();
    }

    private static async Task NotifyRegistrationAttemptAsync(
        IServiceProvider sp,
        TUser user,
        string email,
        CancellationToken cancellationToken)
    {
        var userManager = sp.GetRequiredService<UserManager<TUser>>();
        var ownerEmail = await userManager.GetEmailAsync(user);
        if (string.IsNullOrEmpty(ownerEmail))
        {
            ownerEmail = email;
        }

        var sender = sp.GetService<IAccountSecurityEmailSender<TUser>>()
            ?? CreateLoggingSecurityEmailSender(sp);
        await sender.SendRegistrationAttemptedAsync(user, ownerEmail, cancellationToken);
    }

    public static async Task<Results<Ok, ValidationProblem>> ResetPassword
        ([FromBody] ResetPasswordRequest resetRequest, [FromServices] IServiceProvider sp)
    {
        var userManager = sp.GetRequiredService<UserManager<TUser>>();

        var user = await userManager.FindByEmailAsync(resetRequest.Email);

        if (user is null || !await userManager.IsEmailConfirmedAsync(user))
        {
            // Don't reveal that the user does not exist or is not confirmed, so don't return a 200 if we would have
            // returned a 400 for an invalid code given a valid user email.
            return CreateValidationProblem(IdentityResult.Failed(userManager.ErrorDescriber.InvalidToken()));
        }

        IdentityResult result;
        try
        {
            var code = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(resetRequest.ResetCode));
            result = await userManager.ResetPasswordAsync(user, code, resetRequest.NewPassword);
        }
        catch (FormatException)
        {
            result = IdentityResult.Failed(userManager.ErrorDescriber.InvalidToken());
        }

        if (!result.Succeeded)
        {
            return CreateValidationProblem(result);
        }

        return TypedResults.Ok();
    }

    public static async Task<IResult> TwoFactorStatus(UserManager<TUser> userManager, ClaimsPrincipal user)
    {
        var currentUser = await userManager.GetUserAsync(user);
        if (currentUser is null)
            return Results.Unauthorized();

        return Results.Ok(new
        {
            IsTwoFactorEnabled = await userManager.GetTwoFactorEnabledAsync(currentUser),
            RecoveryCodesLeft = await userManager.CountRecoveryCodesAsync(currentUser),
        });
    }

    public static Task<Results<Ok<TwoFactorResponse>, ValidationProblem, NotFound>> ManageTwoFactor(ClaimsPrincipal claimsPrincipal, [FromBody] TwoFactorRequest tfaRequest, [FromServices] IServiceProvider sp)
        => ManageTwoFactor(claimsPrincipal, tfaRequest, sp, context: null);

    internal static async Task<Results<Ok<TwoFactorResponse>, ValidationProblem, NotFound>> ManageTwoFactor(ClaimsPrincipal claimsPrincipal, TwoFactorRequest tfaRequest, IServiceProvider sp, HttpContext? context)
    {
        var signInManager = sp.GetRequiredService<SignInManager<TUser>>();
        var userManager = signInManager.UserManager;
        if (await userManager.GetUserAsync(claimsPrincipal) is not { } user)
        {
            return TypedResults.NotFound();
        }

        // Changing two-factor settings rotates the security stamp. Carry the caller's session and
        // identity confirmation (ReAuth cookie or X-AuthEndpoints-Reauth token) over to the new stamp so the
        // next step does not ask them to confirm again.
        var reauthBefore = context is null ? null : await ReAuthProofRenewal.CaptureAsync(context);
        var stampBefore = userManager.SupportsUserSecurityStamp ? await userManager.GetSecurityStampAsync(user) : null;

        if (tfaRequest.Enable == true)
        {
            if (tfaRequest.ResetSharedKey)
            {
                return CreateValidationProblem("CannotResetSharedKeyAndEnable",
                    "Resetting the 2fa shared key must disable 2fa until a 2fa token based on the new shared key is validated.");
            }

            if (string.IsNullOrEmpty(tfaRequest.TwoFactorCode))
            {
                return CreateValidationProblem("RequiresTwoFactor",
                    "No 2fa token was provided by the request. A valid 2fa token is required to enable 2fa.");
            }

            if (!await userManager.VerifyTwoFactorTokenAsync(user, userManager.Options.Tokens.AuthenticatorTokenProvider, tfaRequest.TwoFactorCode))
            {
                return CreateValidationProblem("InvalidTwoFactorCode",
                    "The 2fa token provided by the request was invalid. A valid 2fa token is required to enable 2fa.");
            }

            await userManager.SetTwoFactorEnabledAsync(user, true);
        }
        else if (tfaRequest.Enable == false || tfaRequest.ResetSharedKey)
        {
            await userManager.SetTwoFactorEnabledAsync(user, false);
        }

        if (tfaRequest.ResetSharedKey)
        {
            await userManager.ResetAuthenticatorKeyAsync(user);
        }

        string[]? recoveryCodes = null;
        if (tfaRequest.ResetRecoveryCodes || (tfaRequest.Enable == true && await userManager.CountRecoveryCodesAsync(user) == 0))
        {
            var recoveryCodesEnumerable = await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10);
            recoveryCodes = recoveryCodesEnumerable?.ToArray();
        }

        if (tfaRequest.ForgetMachine)
        {
            await signInManager.ForgetTwoFactorClientAsync();
        }

        var key = await userManager.GetAuthenticatorKeyAsync(user);
        var keyWasMissing = string.IsNullOrEmpty(key);
        if (keyWasMissing)
        {
            await userManager.ResetAuthenticatorKeyAsync(user);
            key = await userManager.GetAuthenticatorKeyAsync(user);

            if (string.IsNullOrEmpty(key))
            {
                throw new NotSupportedException("The user manager must produce an authenticator key after reset.");
            }
        }

        if (context is not null && userManager.SupportsUserSecurityStamp
            && !string.Equals(stampBefore, await userManager.GetSecurityStampAsync(user), StringComparison.Ordinal))
        {
            if (await SignInSchemes.IsAuthenticatedAsync(context, IdentityConstants.ApplicationScheme))
            {
                signInManager.AuthenticationScheme = IdentityConstants.ApplicationScheme;
                await signInManager.RefreshSignInAsync(user);
            }

            await ReAuthProofRenewal.RenewAsync(context, userManager, user, reauthBefore, stampBefore);
        }

        // Only expose the shared key when it was just (re)generated or 2FA is being enabled.
        var exposeSharedKey = tfaRequest.ResetSharedKey || keyWasMissing || tfaRequest.Enable == true;

        return TypedResults.Ok(new TwoFactorResponse
        {
            SharedKey = exposeSharedKey ? key! : string.Empty,
            RecoveryCodes = recoveryCodes,
            RecoveryCodesLeft = recoveryCodes?.Length ?? await userManager.CountRecoveryCodesAsync(user),
            IsTwoFactorEnabled = await userManager.GetTwoFactorEnabledAsync(user),
            IsMachineRemembered = await signInManager.IsTwoFactorClientRememberedAsync(user),
        });
    }

    public static async Task<Results<Ok<InfoResponse>, ValidationProblem, NotFound>> ManageInfoGet
        (ClaimsPrincipal claimsPrincipal, [FromServices] IServiceProvider sp)
    {
        var userManager = sp.GetRequiredService<UserManager<TUser>>();
        if (await userManager.GetUserAsync(claimsPrincipal) is not { } user)
        {
            return TypedResults.NotFound();
        }

        return TypedResults.Ok(await InfoAsync(userManager, user));
    }

    public static async Task<Results<Ok<InfoResponse>, ValidationProblem, NotFound>> ManageInfoPost
        (ClaimsPrincipal claimsPrincipal, [FromBody] InfoRequest infoRequest, HttpContext context, [FromServices] IServiceProvider sp, string confirmEmailEndpointName)
    {
        var userManager = sp.GetRequiredService<UserManager<TUser>>();
        if (await userManager.GetUserAsync(claimsPrincipal) is not { } user)
        {
            return TypedResults.NotFound();
        }

        if (!string.IsNullOrEmpty(infoRequest.NewEmail) && !_emailAddressAttribute.IsValid(infoRequest.NewEmail))
        {
            return CreateValidationProblem(IdentityResult.Failed(userManager.ErrorDescriber.InvalidEmail(infoRequest.NewEmail)));
        }

        if (!string.IsNullOrEmpty(infoRequest.NewPassword))
        {
            if (string.IsNullOrEmpty(infoRequest.OldPassword))
            {
                return CreateValidationProblem("OldPasswordRequired",
                    "The old password is required to set a new password. If the old password is forgotten, use /resetPassword.");
            }

            var reauthBefore = await ReAuthProofRenewal.CaptureAsync(context);
            var stampBefore = await StampAsync(userManager, user);
            var changePasswordResult = await userManager.ChangePasswordAsync(user, infoRequest.OldPassword, infoRequest.NewPassword);
            if (!changePasswordResult.Succeeded)
            {
                return CreateValidationProblem(changePasswordResult);
            }

            await KeepCallerSignedInAsync(context, sp, userManager, user, reauthBefore, stampBefore);
        }

        if (!string.IsNullOrEmpty(infoRequest.NewEmail))
        {
            var email = await userManager.GetEmailAsync(user);

            if (email != infoRequest.NewEmail)
            {
                await SendConfirmationEmailAsync(user, userManager, context, infoRequest.NewEmail, confirmEmailEndpointName, isChange: true);
            }
        }

        return TypedResults.Ok(await InfoAsync(userManager, user));
    }

    /// <summary>
    /// Identity allows an account without an email, such as one that signs in by user name. <see cref="InfoResponse.Email"/>
    /// is declared non-nullable by ASP.NET Core, so such an account gets <c>"email": null</c> instead of an exception.
    /// </summary>
    private static async Task<InfoResponse> InfoAsync(UserManager<TUser> userManager, TUser user) => new()
    {
        Email = userManager.SupportsUserEmail ? (await userManager.GetEmailAsync(user))! : null!,
        IsEmailConfirmed = userManager.SupportsUserEmail && await userManager.IsEmailConfirmedAsync(user),
    };

    /// <summary>
    /// After a change that rotates the security stamp, keeps the caller's own application cookie and ReAuth proof valid.
    /// Other sessions still end at their next security stamp check.
    /// </summary>
    private static async Task KeepCallerSignedInAsync(
        HttpContext context,
        IServiceProvider sp,
        UserManager<TUser> userManager,
        TUser user,
        ReAuthProofRenewal.CapturedProof? reauthBefore,
        string? stampBefore)
    {
        if (await SignInSchemes.IsAuthenticatedAsync(context, IdentityConstants.ApplicationScheme))
        {
            var signInManager = sp.GetRequiredService<SignInManager<TUser>>();
            signInManager.AuthenticationScheme = IdentityConstants.ApplicationScheme;
            await signInManager.RefreshSignInAsync(user);
        }

        await ReAuthProofRenewal.RenewAsync(context, userManager, user, reauthBefore, stampBefore);
    }

    private static async Task<string?> StampAsync(UserManager<TUser> userManager, TUser user) =>
        userManager.SupportsUserSecurityStamp ? await userManager.GetSecurityStampAsync(user) : null;

    /// <summary>
    /// Sets a password when the account has none.
    /// Returns 404 when password sign-in is not mapped, and 400 when a password already exists.
    /// Changing an existing password stays on <c>POST /manage/info</c>.
    /// </summary>
    public static async Task<Results<Ok, ValidationProblem, NotFound>> SetPassword(
        ClaimsPrincipal claimsPrincipal,
        [FromBody] SetPasswordRequest request,
        HttpContext context,
        [FromServices] IServiceProvider sp)
    {
        var sender = sp.GetService<IAccountSecurityEmailSender<TUser>>()
            ?? CreateLoggingSecurityEmailSender(sp);
        var userManager = sp.GetRequiredService<UserManager<TUser>>();
        if (!userManager.SupportsUserPassword || !PasswordSignInMap.IsMapped(sp))
        {
            return TypedResults.NotFound();
        }

        if (await userManager.GetUserAsync(claimsPrincipal) is not { } user)
        {
            return TypedResults.NotFound();
        }

        if (await userManager.HasPasswordAsync(user))
        {
            return CreateValidationProblem(IdentityResult.Failed(userManager.ErrorDescriber.UserAlreadyHasPassword()));
        }

        if (string.IsNullOrEmpty(request?.NewPassword))
        {
            return CreateValidationProblem("PasswordRequired", "A password is required.");
        }

        var reauthBefore = await ReAuthProofRenewal.CaptureAsync(context);
        var stampBefore = await StampAsync(userManager, user);
        var addPasswordResult = await userManager.AddPasswordAsync(user, request.NewPassword);
        if (!addPasswordResult.Succeeded)
        {
            return CreateValidationProblem(addPasswordResult);
        }

        await KeepCallerSignedInAsync(context, sp, userManager, user, reauthBefore, stampBefore);

        // An account without an email (one that signs in by user name) has nobody to notify.
        if (userManager.SupportsUserEmail && await userManager.GetEmailAsync(user) is { Length: > 0 } email)
        {
            await sender.SendPasswordSetAsync(user, email, context.RequestAborted);
        }

        return TypedResults.Ok();
    }

    /// <summary>
    /// Removes the password so the account signs in another way, such as with a passkey.
    /// Returns 404 when password sign-in is not mapped, 400 when the account has no password, and 400
    /// <c>LastSignInMethod</c> when the password is the account's only sign-in method. Passkeys, external logins,
    /// and email code (when its sign-in routes are mapped and the email is confirmed) count as other methods.
    /// </summary>
    public static async Task<Results<Ok, ValidationProblem, NotFound>> RemovePassword(
        ClaimsPrincipal claimsPrincipal,
        HttpContext context,
        [FromServices] IServiceProvider sp)
    {
        var userManager = sp.GetRequiredService<UserManager<TUser>>();
        if (!userManager.SupportsUserPassword || !PasswordSignInMap.IsMapped(sp))
        {
            return TypedResults.NotFound();
        }

        if (await userManager.GetUserAsync(claimsPrincipal) is not { } user)
        {
            return TypedResults.NotFound();
        }

        if (!await userManager.HasPasswordAsync(user))
        {
            return CreateValidationProblem("NoPassword", "The account has no password.");
        }

        if (!await CanRemovePasswordAsync(userManager, user, sp))
        {
            return CreateValidationProblem("LastSignInMethod", "Cannot remove the last sign-in method.");
        }

        var reauthBefore = await ReAuthProofRenewal.CaptureAsync(context);
        var stampBefore = await StampAsync(userManager, user);
        var result = await userManager.RemovePasswordAsync(user);
        if (!result.Succeeded)
        {
            return CreateValidationProblem(result);
        }

        await KeepCallerSignedInAsync(context, sp, userManager, user, reauthBefore, stampBefore);

        if (userManager.SupportsUserEmail && await userManager.GetEmailAsync(user) is { Length: > 0 } email)
        {
            var sender = sp.GetService<IAccountSecurityEmailSender<TUser>>() ?? CreateLoggingSecurityEmailSender(sp);
            await sender.SendPasswordRemovedAsync(user, email, context.RequestAborted);
        }

        return TypedResults.Ok();
    }

    private static async Task<bool> CanRemovePasswordAsync(UserManager<TUser> userManager, TUser user, IServiceProvider sp)
    {
        var passkeyCount = userManager.SupportsUserPasskey ? (await userManager.GetPasskeysAsync(user)).Count : 0;
        var loginCount = userManager.SupportsUserLogin ? (await userManager.GetLoginsAsync(user)).Count : 0;
        var emailConfirmed = userManager.SupportsUserEmail && await userManager.IsEmailConfirmedAsync(user);
        return SignInMethodPolicy.CanRemove(
            new SignInMethodFacts(
                HasPassword: true,
                passkeyCount,
                loginCount,
                EmailCodeSignInMap.IsMapped(sp),
                emailConfirmed),
            SignInMethod.Password);
    }

    private static LoggingAccountSecurityEmailSender<TUser> CreateLoggingSecurityEmailSender(IServiceProvider sp)
    {
        var loggerFactory = sp.GetRequiredService<ILoggerFactory>();
        loggerFactory.CreateLogger(AuthEndpointsModules.LogCategory).LogWarning(
            "IAccountSecurityEmailSender<{User}> is not registered. Password-set notices are logged and not sent. Register an implementation to deliver them.",
            typeof(TUser).Name);
        return ActivatorUtilities.CreateInstance<LoggingAccountSecurityEmailSender<TUser>>(sp);
    }

    internal static async Task SendConfirmationEmailAsync(
        TUser user,
        UserManager<TUser> userManager,
        HttpContext context,
        string email,
        string confirmEmailEndpointName,
        bool isChange = false)
    {
        ArgumentException.ThrowIfNullOrEmpty(confirmEmailEndpointName);

        var emailSender = context.RequestServices.GetRequiredService<IEmailSender<TUser>>();
        var linkGenerator = context.RequestServices.GetRequiredService<LinkGenerator>();

        var code = isChange
            ? await userManager.GenerateChangeEmailTokenAsync(user, email)
            : await userManager.GenerateEmailConfirmationTokenAsync(user);
        code = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(code));

        var userId = await userManager.GetUserIdAsync(user);
        var routeValues = new RouteValueDictionary()
        {
            ["userId"] = userId,
            ["code"] = code,
        };

        if (isChange)
        {
            routeValues.Add("changedEmail", email);
        }

        var confirmEmailUrl = linkGenerator.GetUriByName(context, confirmEmailEndpointName, routeValues)
            ?? throw new NotSupportedException($"Could not find endpoint named '{confirmEmailEndpointName}'.");

        await emailSender.SendConfirmationLinkAsync(user, email, HtmlEncoder.Default.Encode(confirmEmailUrl));
    }

    private static ProblemHttpResult CreateLoginFailureResult(Microsoft.AspNetCore.Identity.SignInResult result)
    {
        if (result.RequiresTwoFactor)
        {
            return TypedResults.Problem(
                title: "RequiresTwoFactor",
                detail: "Two-factor authentication is required.",
                statusCode: StatusCodes.Status401Unauthorized);
        }

        return TypedResults.Problem(
            title: "Unauthorized",
            detail: "Invalid credentials.",
            statusCode: StatusCodes.Status401Unauthorized);
    }

    private static ValidationProblem CreateValidationProblem(string errorCode, string errorDescription) =>
        TypedResults.ValidationProblem(new Dictionary<string, string[]> {
            { errorCode, [errorDescription] }
        });

    private static ValidationProblem CreateValidationProblem(IdentityResult result)
    {
        Debug.Assert(!result.Succeeded);
        var errorDictionary = new Dictionary<string, string[]>(1);

        foreach (var error in result.Errors)
        {
            string[] newDescriptions;

            if (errorDictionary.TryGetValue(error.Code, out var descriptions))
            {
                newDescriptions = new string[descriptions.Length + 1];
                Array.Copy(descriptions, newDescriptions, descriptions.Length);
                newDescriptions[descriptions.Length] = error.Description;
            }
            else
            {
                newDescriptions = [error.Description];
            }

            errorDictionary[error.Code] = newDescriptions;
        }

        return TypedResults.ValidationProblem(errorDictionary);
    }
}
