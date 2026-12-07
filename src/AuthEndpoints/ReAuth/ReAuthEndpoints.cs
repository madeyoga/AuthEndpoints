using System.Security.Claims;
using AuthEndpoints.EmailCode;
using AuthEndpoints.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.ReAuth;

internal static class ReAuthEndpoints<TUser>
    where TUser : class, new()
{
    public static Task<Results<Ok<AuthMethodsResponse>, UnauthorizedHttpResult>> AuthMethods(
        ClaimsPrincipal principal,
        UserManager<TUser> userManager)
        => ListAuthMethods(principal, userManager, includeEmailCode: false, services: null);

    public static Task<Results<Ok<AuthMethodsResponse>, UnauthorizedHttpResult>> AuthMethods(
        ClaimsPrincipal principal,
        UserManager<TUser> userManager,
        IServiceProvider services)
        => ListAuthMethods(principal, userManager, includeEmailCode: true, services);

    private static async Task<Results<Ok<AuthMethodsResponse>, UnauthorizedHttpResult>> ListAuthMethods(
        ClaimsPrincipal principal,
        UserManager<TUser> userManager,
        bool includeEmailCode,
        IServiceProvider? services)
    {
        var user = await userManager.GetUserAsync(principal);
        if (user is null)
        {
            return TypedResults.Unauthorized();
        }

        var passkeys = await userManager.GetPasskeysAsync(user);
        var passkeyCount = passkeys.Count;
        var recoveryCodesLeft = await userManager.CountRecoveryCodesAsync(user);
        var emailCode = false;
        if (includeEmailCode
            && services is not null
            && AuthEndpointsFeatures.For(services).EmailCode.CanConfirmIdentity)
        {
            var options = services.GetRequiredService<IOptions<EmailCodeOptions>>().Value;
            emailCode = await EmailCodeReAuthGate.IsAvailableAsync(userManager, user, options);
        }

        // Recovery codes are a second factor: they prove nothing while two-factor authentication is off.
        var twoFactorEnabled = await userManager.GetTwoFactorEnabledAsync(user);
        return TypedResults.Ok(new AuthMethodsResponse(
            Password: await userManager.HasPasswordAsync(user),
            Authenticator: twoFactorEnabled,
            RecoveryCodes: twoFactorEnabled && recoveryCodesLeft > 0,
            Passkeys: passkeyCount > 0,
            PasskeyCount: passkeyCount,
            EmailCode: emailCode));
    }

    public static Task<Results<Ok<EmailCodeSendResponse>, UnauthorizedHttpResult, ProblemHttpResult>> SendEmailCode(
        HttpContext context,
        CancellationToken cancellationToken)
        => EmailCodeReAuthEndpoints<TUser>.Send(context, cancellationToken);

    // Keep a parameter besides HttpContext: a method taking only HttpContext binds to MapPost(string, RequestDelegate),
    // which ignores the returned result.
    public static async Task<Results<ContentHttpResult, UnauthorizedHttpResult, NotFound>> PasskeyOptions(
        ClaimsPrincipal principal,
        HttpContext context)
    {
        var userManager = context.RequestServices.GetRequiredService<UserManager<TUser>>();
        var signInManager = context.RequestServices.GetRequiredService<SignInManager<TUser>>();
        var user = await userManager.GetUserAsync(principal);
        if (user is null)
        {
            return TypedResults.Unauthorized();
        }

        var optionsJson = await signInManager.MakePasskeyRequestOptionsAsync(user);
        return TypedResults.Content(optionsJson, contentType: "application/json");
    }

    public static async Task<Results<Ok<ConfirmIdentityResponse>, UnauthorizedHttpResult, BadRequest<string>, ProblemHttpResult>> ConfirmIdentity(
        [FromBody] ConfirmIdentityRequest request,
        HttpContext context)
    {
        var userManager = context.RequestServices.GetRequiredService<UserManager<TUser>>();
        var signInManager = context.RequestServices.GetRequiredService<SignInManager<TUser>>();
        var tokenService = context.RequestServices.GetRequiredService<ReAuthTokenService>();
        var timeProvider = context.RequestServices.GetRequiredService<TimeProvider>();
        var reAuthOptions = context.RequestServices.GetRequiredService<IOptions<AuthEndpointsReAuthOptions>>().Value;
        var user = await userManager.GetUserAsync(context.User);
        if (user is null)
        {
            return TypedResults.Unauthorized();
        }

        var proofCount =
            (string.IsNullOrEmpty(request.Password) ? 0 : 1)
            + (string.IsNullOrEmpty(request.TwoFactorCode) ? 0 : 1)
            + (string.IsNullOrEmpty(request.TwoFactorRecoveryCode) ? 0 : 1)
            + (string.IsNullOrEmpty(request.CredentialJson) ? 0 : 1)
            + (string.IsNullOrEmpty(request.EmailCode) ? 0 : 1);

        if (proofCount != 1)
        {
            return TypedResults.BadRequest(
                "Provide exactly one of Password, TwoFactorCode, TwoFactorRecoveryCode, CredentialJson, or EmailCode.");
        }

        // A locked-out account gets no step-up, whatever the proof.
        if (userManager.SupportsUserLockout && await userManager.IsLockedOutAsync(user))
        {
            return TypedResults.Unauthorized();
        }

        var valid = false;

        if (!string.IsNullOrEmpty(request.CredentialJson))
        {
            var assertionResult = await signInManager.PerformPasskeyAssertionAsync(request.CredentialJson);
            if (!assertionResult.Succeeded || assertionResult.User is null)
            {
                return TypedResults.Unauthorized();
            }

            var currentUserId = await userManager.GetUserIdAsync(user);
            var assertedUserId = await userManager.GetUserIdAsync(assertionResult.User);
            if (!string.Equals(currentUserId, assertedUserId, StringComparison.Ordinal))
            {
                return TypedResults.Unauthorized();
            }

            var updateResult = await userManager.AddOrUpdatePasskeyAsync(assertionResult.User, assertionResult.Passkey);
            if (!updateResult.Succeeded)
            {
                return TypedResults.Problem(
                    detail: "Passkey assertion succeeded but the credential could not be updated.",
                    statusCode: StatusCodes.Status400BadRequest);
            }

            valid = true;
        }
        else if (!string.IsNullOrEmpty(request.TwoFactorCode))
        {
            if (!await userManager.GetTwoFactorEnabledAsync(user))
            {
                return TypedResults.Unauthorized();
            }

            valid = await userManager.VerifyTwoFactorTokenAsync(
                user,
                userManager.Options.Tokens.AuthenticatorTokenProvider,
                request.TwoFactorCode);
            await CountTwoFactorAttemptAsync(userManager, user, valid);
        }
        else if (!string.IsNullOrEmpty(request.TwoFactorRecoveryCode))
        {
            if (!await userManager.GetTwoFactorEnabledAsync(user))
            {
                return TypedResults.Unauthorized();
            }

            var redeemResult = await userManager.RedeemTwoFactorRecoveryCodeAsync(user, request.TwoFactorRecoveryCode);
            valid = redeemResult.Succeeded;
            await CountTwoFactorAttemptAsync(userManager, user, valid);
        }
        else if (!string.IsNullOrEmpty(request.Password))
        {
            var passwordResult = await signInManager.CheckPasswordSignInAsync(user, request.Password, lockoutOnFailure: true);
            valid = passwordResult.Succeeded;
        }
        else if (!string.IsNullOrEmpty(request.EmailCode))
        {
            var outcome = await EmailCodeReAuthEndpoints<TUser>.Verify(
                context,
                userManager,
                user,
                request.EmailCode,
                context.RequestAborted);
            if (outcome == EmailCodeReAuthVerifyStatus.Unavailable)
            {
                return EmailCodeReAuthEndpoints<TUser>.Unavailable();
            }

            valid = outcome == EmailCodeReAuthVerifyStatus.Valid;
        }

        if (!valid)
        {
            return TypedResults.Unauthorized();
        }

        var now = timeProvider.GetUtcNow();
        var authProps = new AuthenticationProperties
        {
            IsPersistent = false,
            ExpiresUtc = now.Add(reAuthOptions.Lifetime)
        };

        var claims = await CreateProofClaimsAsync(context, userManager, user, now);

        if (await ShouldIssueReAuthCookieAsync(context))
        {
            var scheme = AuthEndpointsConstants.ReAuthScheme;
            var identity = new ClaimsIdentity(claims, scheme);
            await context.SignInAsync(scheme, new ClaimsPrincipal(identity), authProps);
        }

        var reauthToken = tokenService.CreateToken(claims);
        return TypedResults.Ok(new ConfirmIdentityResponse { ReauthToken = reauthToken });
    }

    /// <summary>
    /// Counts an authenticator or recovery-code proof toward lockout, as two-factor sign-in does:
    /// a failure is an access failure and a success resets the count.
    /// </summary>
    private static async Task CountTwoFactorAttemptAsync(UserManager<TUser> userManager, TUser user, bool valid)
    {
        if (!userManager.SupportsUserLockout)
        {
            return;
        }

        if (valid)
        {
            await userManager.ResetAccessFailedCountAsync(user);
        }
        else
        {
            await userManager.AccessFailedAsync(user);
        }
    }

    /// <summary>
    /// Cookie sign-ins receive the ReAuth cookie and <c>reauthToken</c>.
    /// A caller authenticated with <c>Authorization: Bearer</c> and a scheme in
    /// <see cref="AuthEndpointsAntiforgeryOptions.BearerSchemes"/> receives the token only,
    /// the same rule that lets <c>RequireAntiforgery()</c> skip the CSRF check.
    /// Identity bearer principals use the application identity type, so this checks schemes.
    /// </summary>
    private static async Task<bool> ShouldIssueReAuthCookieAsync(HttpContext context)
    {
        return !await BearerRequest.IsHeaderBearerOnlyAsync(context);
    }

    private static async Task<Claim[]> CreateProofClaimsAsync(
        HttpContext context,
        UserManager<TUser> userManager,
        TUser user,
        DateTimeOffset now)
    {
        var stampClaimType = userManager.Options.ClaimsIdentity.SecurityStampClaimType;
        var claims = new List<Claim>
        {
            new("Reauth", "true"),
            new("ReauthTime", now.ToUnixTimeSeconds().ToString()),
        };

        foreach (var claim in context.User.Claims)
        {
            if (string.Equals(claim.Type, stampClaimType, StringComparison.Ordinal)
                || string.Equals(claim.Type, "Reauth", StringComparison.Ordinal)
                || string.Equals(claim.Type, "ReauthTime", StringComparison.Ordinal))
            {
                continue;
            }

            claims.Add(claim);
        }

        if (userManager.SupportsUserSecurityStamp)
        {
            var stamp = await userManager.GetSecurityStampAsync(user);
            if (!string.IsNullOrEmpty(stamp))
            {
                claims.Add(new Claim(stampClaimType, stamp));
            }
        }

        return claims.ToArray();
    }
}
