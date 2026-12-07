using System.Diagnostics.CodeAnalysis;
using AuthEndpoints.Identity;
using AuthEndpoints.Jwt;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthEndpoints.SignIn;

/// <summary>
/// Password sign-in used by parameterless password maps, by maps that name a session or completer,
/// and by JWT <c>POST /create</c>. An explicit <c>PasswordLoginMode</c> stays on the 3.4.1 handlers.
/// </summary>
internal static class PasswordCompleterSignIn<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor)] TUser>
    where TUser : class
{
    public static async Task<IResult> Handle(
        PasswordLoginRequest login,
        bool? useCookies,
        bool? useSessionCookies,
        HttpContext httpContext,
        string completerName)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentException.ThrowIfNullOrWhiteSpace(completerName);

        if (login is null || string.IsNullOrEmpty(login.Email))
        {
            return InvalidCredentials();
        }

        var services = httpContext.RequestServices;
        var userManager = services.GetRequiredService<UserManager<TUser>>();
        var signInManager = services.GetRequiredService<SignInManager<TUser>>();
        var user = await CheckPasswordAsync(userManager, signInManager, login.Email, login.Password);
        if (user is null)
        {
            return InvalidCredentials();
        }

        return await FinishAsync(
            httpContext,
            signInManager,
            userManager,
            user,
            login.TwoFactorCode,
            login.TwoFactorRecoveryCode,
            useCookies,
            useSessionCookies,
            completerName,
            requiresTwoFactorExtension: false);
    }

    public static async Task<IResult> HandleCreate(PasswordLoginRequest request, HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        if (request is null || string.IsNullOrEmpty(request.Email) || string.IsNullOrEmpty(request.Password))
        {
            return Results.BadRequest(SimpleJwtInvalidRequestResponse.MissingCredentials);
        }

        var services = httpContext.RequestServices;
        var userManager = services.GetRequiredService<UserManager<TUser>>();
        var signInManager = services.GetRequiredService<SignInManager<TUser>>();
        var user = await CheckPasswordAsync(userManager, signInManager, request.Email, request.Password);
        if (user is null)
        {
            return InvalidCredentials();
        }

        return await FinishAsync(
            httpContext,
            signInManager,
            userManager,
            user,
            request.TwoFactorCode,
            request.TwoFactorRecoveryCode,
            useCookies: null,
            useSessionCookies: null,
            SignInCompleters.Jwt,
            requiresTwoFactorExtension: true);
    }

    /// <summary>
    /// The password check every session shares. The account is found by user name, which AuthEndpoints sets to the
    /// email. An unknown account, a null password, a lockout and a not-allowed account each run one password-hash
    /// verify, so they take about as long as a wrong password. Returns null for every failure.
    /// </summary>
    private static async Task<TUser?> CheckPasswordAsync(
        UserManager<TUser> userManager,
        SignInManager<TUser> signInManager,
        string userName,
        string? password)
    {
        // A null password can arrive despite `required`. Treat it like an unknown account, before any lookup.
        if (string.IsNullOrEmpty(password))
        {
            PasswordHashTiming<TUser>.VerifyUnknownUser(userManager.PasswordHasher, password);
            return null;
        }

        var user = await userManager.FindByNameAsync(userName);
        if (user is null)
        {
            PasswordHashTiming<TUser>.VerifyUnknownUser(userManager.PasswordHasher, password);
            return null;
        }

        var result = await signInManager.CheckPasswordSignInAsync(user, password, lockoutOnFailure: true);
        if (!result.Succeeded)
        {
            if (result.IsLockedOut || result.IsNotAllowed)
            {
                // These results return before the hasher runs. Pay the same cost as a wrong password.
                PasswordHashTiming<TUser>.VerifyUnknownUser(userManager.PasswordHasher, password);
            }

            return null;
        }

        return user;
    }

    private static async Task<IResult> FinishAsync(
        HttpContext httpContext,
        SignInManager<TUser> signInManager,
        UserManager<TUser> userManager,
        TUser user,
        string? twoFactorCode,
        string? twoFactorRecoveryCode,
        bool? useCookies,
        bool? useSessionCookies,
        string completerName,
        bool requiresTwoFactorExtension)
    {
        var cookieScheme = UsesApplicationCookie(completerName, useCookies, useSessionCookies);
        var usedTwoFactor = false;
        var rememberClient = false;
        if (await signInManager.IsTwoFactorEnabledAsync(user))
        {
            var remembered = cookieScheme && await signInManager.IsTwoFactorClientRememberedAsync(user);
            if (!remembered)
            {
                if (!string.IsNullOrEmpty(twoFactorCode))
                {
                    var valid = await userManager.VerifyTwoFactorTokenAsync(
                        user,
                        userManager.Options.Tokens.AuthenticatorTokenProvider,
                        twoFactorCode);
                    if (!valid)
                    {
                        await RecordAccessFailedAsync(userManager, user);
                        return InvalidCredentials();
                    }

                    await ResetAccessFailedAsync(userManager, user);
                    usedTwoFactor = true;
                    rememberClient = cookieScheme && IsPersistent(completerName, useCookies, useSessionCookies);
                }
                else if (!string.IsNullOrEmpty(twoFactorRecoveryCode))
                {
                    var redeemed = await userManager.RedeemTwoFactorRecoveryCodeAsync(user, twoFactorRecoveryCode);
                    if (!redeemed.Succeeded)
                    {
                        // TwoFactorRecoveryCodeSignInAsync does not count a bad code. The shared pipeline does,
                        // so JWT /create and password login agree.
                        await RecordAccessFailedAsync(userManager, user);
                        return InvalidCredentials();
                    }

                    await ResetAccessFailedAsync(userManager, user);
                    usedTwoFactor = true;
                }
                else
                {
                    return RequiresTwoFactor(requiresTwoFactorExtension);
                }
            }
        }

        var completer = httpContext.RequestServices.GetRequiredKeyedService<ISignInCompleter<TUser>>(completerName);
        return await completer.CompleteAsync(
            httpContext,
            user,
            new SignInCompletionContext
            {
                Method = SignInMethod.Password,
                UseCookies = useCookies,
                UseSessionCookies = useSessionCookies,
                UsedTwoFactor = usedTwoFactor,
                RememberTwoFactorClient = rememberClient,
            },
            httpContext.RequestAborted);
    }

    private static async Task RecordAccessFailedAsync(UserManager<TUser> userManager, TUser user)
    {
        if (userManager.SupportsUserLockout)
        {
            await userManager.AccessFailedAsync(user);
        }
    }

    private static async Task ResetAccessFailedAsync(UserManager<TUser> userManager, TUser user)
    {
        if (userManager.SupportsUserLockout)
        {
            await userManager.ResetAccessFailedCountAsync(user);
        }
    }

    private static bool UsesApplicationCookie(string completerName, bool? useCookies, bool? useSessionCookies)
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

    private static bool IsPersistent(string completerName, bool? useCookies, bool? useSessionCookies)
    {
        if (string.Equals(completerName, SignInCompleters.Cookie, StringComparison.Ordinal))
        {
            return useSessionCookies == false;
        }

        return useCookies == true && useSessionCookies != true;
    }

    private static IResult RequiresTwoFactor(bool includeExtension)
    {
        if (!includeExtension)
        {
            return TypedResults.Problem(
                title: "RequiresTwoFactor",
                detail: "Two-factor authentication is required.",
                statusCode: StatusCodes.Status401Unauthorized);
        }

        return TypedResults.Problem(
            title: "RequiresTwoFactor",
            detail: "Two-factor authentication is required.",
            statusCode: StatusCodes.Status401Unauthorized,
            extensions: new Dictionary<string, object?>
            {
                ["requiresTwoFactor"] = true,
            });
    }

    private static IResult InvalidCredentials()
    {
        return TypedResults.Problem(
            title: "Unauthorized",
            detail: "Invalid credentials.",
            statusCode: StatusCodes.Status401Unauthorized);
    }
}
