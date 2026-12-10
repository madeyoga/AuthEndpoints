using System.Security.Claims;
using AuthEndpoints.EmailCode;
using AuthEndpoints.Identity;
using AuthEndpoints.SignIn;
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
    internal const string ProofNotAcceptedTitle = "ProofNotAccepted";

    public static async Task<Results<Ok<AuthMethodsResponse>, UnauthorizedHttpResult>> AuthMethods(
        ClaimsPrincipal principal,
        UserManager<TUser> userManager,
        IServiceProvider services)
    {
        var user = await userManager.GetUserAsync(principal);
        if (user is null)
        {
            return TypedResults.Unauthorized();
        }

        var factors = await ReAuthFactors.ReadAsync(services, userManager, user);
        var accepted = services.GetRequiredService<ReAuthStepUpRules>().AcceptedProofs(factors);

        // Recovery codes are a second factor: they prove nothing while two-factor authentication is off.
        return TypedResults.Ok(new AuthMethodsResponse(
            Password: factors.HasPassword,
            Authenticator: factors.TwoFactorEnabled,
            RecoveryCodes: factors.TwoFactorEnabled && factors.RecoveryCodesLeft > 0,
            Passkeys: factors.HasPasskey,
            PasskeyCount: factors.PasskeyCount,
            EmailCode: accepted.Contains(ReAuthStepUpRules.EmailCodeProof))
        {
            AcceptedProofs = accepted,
        });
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
        // The 200 carries reauthToken; every answer reveals step-up state.
        NoStoreResponse.Apply(context);
        var user = await userManager.GetUserAsync(context.User);
        if (user is null)
        {
            return TypedResults.Unauthorized();
        }

        var rules = context.RequestServices.GetRequiredService<ReAuthStepUpRules>();
        var factors = await ReAuthFactors.ReadAsync(context.RequestServices, userManager, user, countRecoveryCodes: false);
        var presented = Presented(request);
        switch (rules.Decide(factors, presented))
        {
            case ReAuthProofOutcome.Malformed:
                return TypedResults.BadRequest(rules.MalformedMessage);
            case ReAuthProofOutcome.NotAccepted:
                // Decided from the account's factors alone, before any secret is checked: no lockout count.
                return ProofNotAccepted(rules.AcceptedProofs(factors));
        }

        // A locked-out account gets no step-up, whatever the proof.
        if (userManager.SupportsUserLockout && await userManager.IsLockedOutAsync(user))
        {
            return TypedResults.Unauthorized();
        }

        var valid = false;

        if (presented == (ReAuthProofKinds.Password | ReAuthProofKinds.EmailCode))
        {
            var outcome = await VerifyPasswordAndEmailCodeAsync(context, userManager, user, request);
            if (outcome == EmailCodeReAuthVerifyStatus.Unavailable)
            {
                return EmailCodeReAuthEndpoints<TUser>.Unavailable();
            }

            valid = outcome == EmailCodeReAuthVerifyStatus.Valid;
        }
        else if (!string.IsNullOrEmpty(request.CredentialJson))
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
            if (!factors.TwoFactorEnabled)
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
            if (!factors.TwoFactorEnabled)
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
            // AnyFactor checks every single proof against the account, so the email code is refused here when the
            // account has a stronger factor. StrongestAvailable already refused it in Decide.
            if (!rules.AcceptedProofs(factors).Contains(ReAuthStepUpRules.EmailCodeProof))
            {
                return EmailCodeReAuthEndpoints<TUser>.Unavailable();
            }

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

        var claims = await CreateProofClaimsAsync(context, userManager, user, now, ProofMethods(
            presented,
            AuthenticationMethodReferences.UserVerificationRequired(context.RequestServices.GetService<IOptions<IdentityPasskeyOptions>>())));

        if (await ShouldIssueReAuthCookieAsync(context))
        {
            var scheme = AuthEndpointsConstants.ReAuthScheme;
            var identity = new ClaimsIdentity(claims, scheme);
            await context.SignInAsync(scheme, new ClaimsPrincipal(identity), authProps);
        }

        var reauthToken = tokenService.CreateToken(claims);
        return TypedResults.Ok(new ConfirmIdentityResponse { ReauthToken = reauthToken });
    }

    private static ReAuthProofKinds Presented(ConfirmIdentityRequest request)
    {
        var kinds = ReAuthProofKinds.None;
        if (!string.IsNullOrEmpty(request.Password))
        {
            kinds |= ReAuthProofKinds.Password;
        }

        if (!string.IsNullOrEmpty(request.TwoFactorCode))
        {
            kinds |= ReAuthProofKinds.TwoFactorCode;
        }

        if (!string.IsNullOrEmpty(request.TwoFactorRecoveryCode))
        {
            kinds |= ReAuthProofKinds.TwoFactorRecoveryCode;
        }

        if (!string.IsNullOrEmpty(request.CredentialJson))
        {
            kinds |= ReAuthProofKinds.Passkey;
        }

        if (!string.IsNullOrEmpty(request.EmailCode))
        {
            kinds |= ReAuthProofKinds.EmailCode;
        }

        return kinds;
    }

    private static ProblemHttpResult ProofNotAccepted(IReadOnlyList<string> acceptedProofs)
    {
        return TypedResults.Problem(
            title: ProofNotAcceptedTitle,
            detail: "This account cannot confirm its identity with this proof. Send one of acceptedProofs.",
            statusCode: StatusCodes.Status400BadRequest,
            extensions: new Dictionary<string, object?> { ["acceptedProofs"] = acceptedProofs.ToArray() });
    }

    /// <summary>
    /// The <c>password+emailCode</c> fallback. Both must be right. The password is checked first, so a wrong password
    /// does not spend the code. Lockout counts as for each proof alone, but a right password does not reset the count
    /// until the code is right too, so knowing the password does not buy unlimited code guesses.
    /// </summary>
    private static async Task<EmailCodeReAuthVerifyStatus> VerifyPasswordAndEmailCodeAsync(
        HttpContext context,
        UserManager<TUser> userManager,
        TUser user,
        ConfirmIdentityRequest request)
    {
        if (!await userManager.CheckPasswordAsync(user, request.Password!))
        {
            if (userManager.SupportsUserLockout)
            {
                await userManager.AccessFailedAsync(user);
            }

            return EmailCodeReAuthVerifyStatus.Invalid;
        }

        var outcome = await EmailCodeReAuthEndpoints<TUser>.Verify(
            context,
            userManager,
            user,
            request.EmailCode!,
            context.RequestAborted);
        if (outcome == EmailCodeReAuthVerifyStatus.Valid && userManager.SupportsUserLockout)
        {
            await userManager.ResetAccessFailedCountAsync(user);
        }

        return outcome;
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

    /// <summary>
    /// RFC 8176 <c>amr</c> for the proof itself: what this step-up checked, not how the session signed in.
    /// A passkey is <c>pop</c>, plus <c>mfa</c> when Identity requires user verification (the .NET default, and required
    /// by StrongestAvailable). The password+emailCode fallback is <c>pwd</c> and <c>otp</c> without <c>mfa</c>: the code goes
    /// to the inbox an account recovery also trusts.
    /// </summary>
    private static string[] ProofMethods(ReAuthProofKinds presented, bool userVerificationRequired)
    {
        var methods = new List<string>(3);
        if (presented.HasFlag(ReAuthProofKinds.Password))
        {
            methods.Add(AuthenticationMethodReferences.Password);
        }

        if ((presented & (ReAuthProofKinds.TwoFactorCode | ReAuthProofKinds.TwoFactorRecoveryCode | ReAuthProofKinds.EmailCode)) != 0)
        {
            methods.Add(AuthenticationMethodReferences.OneTimePassword);
        }

        if (presented.HasFlag(ReAuthProofKinds.Passkey))
        {
            methods.Add(AuthenticationMethodReferences.ProofOfPossession);
            if (userVerificationRequired)
            {
                methods.Add(AuthenticationMethodReferences.MultiFactor);
            }
        }

        return methods.ToArray();
    }

    private static async Task<Claim[]> CreateProofClaimsAsync(
        HttpContext context,
        UserManager<TUser> userManager,
        TUser user,
        DateTimeOffset now,
        string[] proofMethods)
    {
        var stampClaimType = userManager.Options.ClaimsIdentity.SecurityStampClaimType;
        var claims = new List<Claim>
        {
            new("Reauth", "true"),
            new("ReauthTime", now.ToUnixTimeSeconds().ToString()),
        };

        foreach (var claim in context.User.Claims)
        {
            // The session's amr says how the user signed in. The proof carries its own amr below.
            if (string.Equals(claim.Type, stampClaimType, StringComparison.Ordinal)
                || string.Equals(claim.Type, "Reauth", StringComparison.Ordinal)
                || string.Equals(claim.Type, "ReauthTime", StringComparison.Ordinal)
                || string.Equals(claim.Type, AuthenticationMethodReferences.ClaimType, StringComparison.Ordinal))
            {
                continue;
            }

            claims.Add(claim);
        }

        claims.AddRange(proofMethods.Select(method => new Claim(AuthenticationMethodReferences.ClaimType, method)));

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
