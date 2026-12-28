using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using AuthEndpoints.EmailCode;
using AuthEndpoints.Identity;
using AuthEndpoints.ReAuth;
using AuthEndpoints.SignIn;
using SignInMethod = AuthEndpoints.SignInMethod;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Mvc;

namespace AuthEndpoints.Passkey;

internal static class PasskeyEndpoints<TUser>
    where TUser : class, new()
{
    private static readonly EmailAddressAttribute EmailAddressAttribute = new();

    // Keep a parameter besides HttpContext: a method taking only HttpContext binds to MapPost(string, RequestDelegate),
    // which ignores the returned result.
    public static async Task<Results<ContentHttpResult, NotFound, ValidationProblem, ProblemHttpResult>> CreationOptions(
        ClaimsPrincipal principal,
        HttpContext context)
    {
        var userManager = context.RequestServices.GetRequiredService<UserManager<TUser>>();
        var signInManager = context.RequestServices.GetRequiredService<SignInManager<TUser>>();
        var user = await userManager.GetUserAsync(principal);
        if (user is null)
        {
            return TypedResults.NotFound();
        }

        var userId = await userManager.GetUserIdAsync(user);
        var userName = await userManager.GetUserNameAsync(user) ?? "User";

        var optionsJson = await signInManager.MakePasskeyCreationOptionsAsync(new()
        {
            Id = userId,
            Name = userName,
            DisplayName = userName
        });

        return TypedResults.Content(optionsJson, contentType: "application/json");
    }

    public static async Task<ContentHttpResult> RequestOptions(
        [FromBody] PasskeyRequestOptionsRequest? request,
        HttpContext context)
    {
        var userManager = context.RequestServices.GetRequiredService<UserManager<TUser>>();
        var signInManager = context.RequestServices.GetRequiredService<SignInManager<TUser>>();
        var email = request?.Email?.Trim();
        var user = string.IsNullOrEmpty(email) ? null : await userManager.FindByEmailAsync(email);
        var optionsJson = await signInManager.MakePasskeyRequestOptionsAsync(user);
        return TypedResults.Content(optionsJson, contentType: "application/json");
    }

    public static async Task<Results<Ok<PasskeyCredentialResponse>, NotFound, ValidationProblem, ProblemHttpResult>> AddPasskey(
        [FromBody] PasskeyVerifyAndStoreRequest request,
        HttpContext context)
    {
        var userManager = context.RequestServices.GetRequiredService<UserManager<TUser>>();
        var signInManager = context.RequestServices.GetRequiredService<SignInManager<TUser>>();
        var user = await userManager.GetUserAsync(context.User);
        if (user is null)
        {
            return TypedResults.NotFound();
        }

        if (string.IsNullOrEmpty(request.CredentialJson))
        {
            return TypedResults.Problem(
                detail: "The browser did not provide a passkey.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var name = PasskeyHttp.NormalizeName(request.Name, out var nameProblem);
        if (nameProblem is not null)
        {
            return nameProblem;
        }

        var (attestationResult, ceremonyProblem) = await PasskeyHttp.TryPerformAsync(
            () => signInManager.PerformPasskeyAttestationAsync(request.CredentialJson));
        if (ceremonyProblem is not null)
        {
            return ceremonyProblem;
        }

        if (!attestationResult!.Succeeded)
        {
            return TypedResults.Problem(
                detail: $"Could not add the passkey: {attestationResult.Failure.Message}",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var signedInUserId = await userManager.GetUserIdAsync(user);
        if (attestationResult.UserEntity is null
            || !string.Equals(attestationResult.UserEntity.Id, signedInUserId, StringComparison.Ordinal))
        {
            return PasskeyHttp.UserMismatchProblem();
        }

        var passkey = attestationResult.Passkey;
        passkey.Name = name;
        var addPasskeyResult = await userManager.AddOrUpdatePasskeyAsync(user, passkey);
        if (!addPasskeyResult.Succeeded)
        {
            return TypedResults.Problem(
                detail: "The passkey could not be added to your account.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        return TypedResults.Ok(PasskeyHttp.ToCredentialResponse(passkey));
    }

    public static async Task<Results<Ok<PasskeyListResponse>, NotFound>> ListPasskeys(
        ClaimsPrincipal principal,
        HttpContext context)
    {
        var userManager = context.RequestServices.GetRequiredService<UserManager<TUser>>();
        var user = await userManager.GetUserAsync(principal);
        if (user is null)
        {
            return TypedResults.NotFound();
        }

        var passkeys = await userManager.GetPasskeysAsync(user);
        var response = passkeys.Select(PasskeyHttp.ToCredentialResponse).ToList();

        return TypedResults.Ok(new PasskeyListResponse(response));
    }

    public static async Task<Results<Ok, NotFound, ValidationProblem, ProblemHttpResult>> RenamePasskey(
        [FromBody] PasskeyRenameRequest request,
        HttpContext context)
    {
        var userManager = context.RequestServices.GetRequiredService<UserManager<TUser>>();
        var user = await userManager.GetUserAsync(context.User);
        if (user is null)
        {
            return TypedResults.NotFound();
        }

        if (!PasskeyHttp.TryDecodeCredentialId(request.Id, out var credentialId))
        {
            return PasskeyHttp.InvalidCredentialIdProblem();
        }

        var passkey = await userManager.GetPasskeyAsync(user, credentialId);
        if (passkey is null)
        {
            return TypedResults.NotFound();
        }

        var name = PasskeyHttp.NormalizeName(request.NewName, out var nameProblem);
        if (nameProblem is not null)
        {
            return nameProblem;
        }

        passkey.Name = name;
        var updateResult = await userManager.AddOrUpdatePasskeyAsync(user, passkey);
        if (!updateResult.Succeeded)
        {
            return TypedResults.Problem(
                detail: "The passkey could not be updated.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        return TypedResults.Ok();
    }

    public static async Task<Results<Ok, NotFound, ValidationProblem, ProblemHttpResult>> DeletePasskey(
        string credentialIdUrl,
        HttpContext context)
    {
        var userManager = context.RequestServices.GetRequiredService<UserManager<TUser>>();
        var user = await userManager.GetUserAsync(context.User);
        if (user is null)
        {
            return TypedResults.NotFound();
        }

        if (!PasskeyHttp.TryDecodeCredentialId(credentialIdUrl, out var credentialId))
        {
            return PasskeyHttp.InvalidCredentialIdProblem();
        }

        var passkey = await userManager.GetPasskeyAsync(user, credentialId);
        if (passkey is null)
        {
            return TypedResults.NotFound();
        }

        if (!await CanRemovePasskeyAsync(userManager, user, context))
        {
            return PasskeyHttp.LastSignInMethodProblem();
        }

        var reauthBefore = await ReAuthProofRenewal.CaptureAsync(context);
        var stampBefore = userManager.SupportsUserSecurityStamp ? await userManager.GetSecurityStampAsync(user) : null;
        var result = await userManager.RemovePasskeyAsync(user, credentialId);
        if (!result.Succeeded)
        {
            // The store can delete the passkey before the user update fails on a concurrent change, such as another
            // sign-in method being removed at the same time. If that left the account with no way to sign in, put
            // the passkey back. Otherwise leave it removed: another request may have removed it legitimately.
            await RestorePasskeyAsync(context, await userManager.GetUserIdAsync(user), passkey);
            return TypedResults.Problem(
                detail: "The passkey could not be deleted.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        // Identity does not rotate the stamp when a passkey is removed. Rotate it so sessions, refresh tokens and
        // ReAuth proofs that may have come from that passkey end, as when a password or external login is removed.
        if (userManager.SupportsUserSecurityStamp)
        {
            var stamp = await userManager.UpdateSecurityStampAsync(user);
            if (!stamp.Succeeded)
            {
                return TypedResults.Problem(
                    detail: "The passkey could not be deleted.",
                    statusCode: StatusCodes.Status400BadRequest);
            }

            await ReAuthProofRenewal.KeepCallerSignedInAsync(context, userManager, user, reauthBefore, stampBefore);
        }

        return TypedResults.Ok();
    }

    // Uses a new scope: the request's user entity is left modified by the failed update and would fail again.
    private static async Task RestorePasskeyAsync(HttpContext context, string userId, UserPasskeyInfo passkey)
    {
        await using var scope = context.RequestServices.GetRequiredService<IServiceScopeFactory>().CreateAsyncScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TUser>>();
        if (await userManager.FindByIdAsync(userId) is { } user
            && await userManager.GetPasskeyAsync(user, passkey.CredentialId) is null
            && !SignInMethodPolicy.HasAny(await SignInFactsAsync(userManager, user, context)))
        {
            await userManager.AddOrUpdatePasskeyAsync(user, passkey);
        }
    }

    public static async Task<Results<ContentHttpResult, ValidationProblem, ProblemHttpResult>> RegisterOptions(
        [FromBody] PasskeyRegisterOptionsRequest request,
        IPasskeyUserIdFactory userIdFactory,
        HttpContext context)
    {
        var signInManager = context.RequestServices.GetRequiredService<SignInManager<TUser>>();
        var email = request.Email.Trim();
        if (string.IsNullOrEmpty(email) || !EmailAddressAttribute.IsValid(email))
        {
            return TypedResults.ValidationProblem(new Dictionary<string, string[]>
            {
                ["Email"] = ["A valid email is required for registration."]
            });
        }

        // Known and unknown emails both receive creation options. There is no shorter branch and no switch.
        if (signInManager.UserManager.SupportsUserEmail
            && await signInManager.UserManager.FindByEmailAsync(email) is null
            && signInManager.Context.RequestServices.GetService<IDataProtectionProvider>() is { } dataProtection)
        {
            EnumerationPadding.Protect(dataProtection, email);
        }

        var userId = UserIdHelper.CreateUserIdString(typeof(TUser), userIdFactory);
        var optionsJson = await signInManager.MakePasskeyCreationOptionsAsync(new()
        {
            Id = userId,
            Name = email,
            DisplayName = email
        });

        return TypedResults.Content(optionsJson, contentType: "application/json");
    }

    public static async Task<IResult> Register(
        PasskeyRegisterRequest request,
        bool? useCookies,
        bool? useSessionCookies,
        HttpContext httpContext,
        UserManager<TUser> userManager,
        IUserStore<TUser> userStore,
        SignInManager<TUser> signInManager,
        string confirmEmailEndpointName,
        CancellationToken cancellationToken)
    {
        if (userStore is not IUserEmailStore<TUser> emailStore)
        {
            throw new NotSupportedException($"{nameof(PasskeyEndpoints<>)} requires IUserEmailStore<TUser>.");
        }

        var email = request.Email?.Trim();
        if (string.IsNullOrEmpty(email) || !EmailAddressAttribute.IsValid(email))
        {
            return TypedResults.ValidationProblem(new Dictionary<string, string[]>
            {
                ["Email"] = ["A valid email is required for registration."]
            });
        }

        // Failures before a successful attestation share one problem. The email is not read on this path,
        // so a known address and an unknown address return the same body.
        if (string.IsNullOrEmpty(request.CredentialJson))
        {
            return RegistrationNotCompleted();
        }

        var (attestationResult, _) = await PasskeyHttp.TryPerformAsync(
            () => signInManager.PerformPasskeyAttestationAsync(request.CredentialJson));
        if (attestationResult is not { Succeeded: true })
        {
            return RegistrationNotCompleted();
        }

        var userEntity = attestationResult.UserEntity;
        if (await userManager.FindByEmailAsync(email) is not null
            || await userManager.FindByIdAsync(userEntity.Id) is not null)
        {
            return RegistrationNotCompleted();
        }

        var user = new TUser();
        UserIdHelper.SetUserId(user, userEntity.Id);
        await userStore.SetUserNameAsync(user, email, CancellationToken.None);
        await emailStore.SetEmailAsync(user, email, CancellationToken.None);

        var createUserResult = await userManager.CreateAsync(user);
        if (!createUserResult.Succeeded)
        {
            return RegistrationNotCompleted();
        }

        var addPasskeyResult = await userManager.AddOrUpdatePasskeyAsync(user, attestationResult.Passkey);
        if (!addPasskeyResult.Succeeded)
        {
            return TypedResults.Problem(
                detail: "The passkey could not be added to your account.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        await IdentityApiEndpoints<TUser>.SendConfirmationEmailAsync(
            user,
            userManager,
            httpContext,
            email,
            confirmEmailEndpointName);

        return await PasskeySignInGate.CompleteIfAllowedAsync(
            signInManager,
            httpContext,
            user,
            PasskeySignInKind.Register,
            attestationResult.Passkey.CredentialId,
            useCookies,
            useSessionCookies,
            cancellationToken);
    }

    public static async Task<IResult> Login(
        [FromBody] PasskeyLoginRequest request,
        [FromQuery] bool? useCookies,
        [FromQuery] bool? useSessionCookies,
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        var userManager = httpContext.RequestServices.GetRequiredService<UserManager<TUser>>();
        var signInManager = httpContext.RequestServices.GetRequiredService<SignInManager<TUser>>();
        if (PasskeyTwoFactorSignIn.ValidateBody(request) is { } invalidBody)
        {
            return invalidBody;
        }

        if (!string.IsNullOrEmpty(request.TwoFactorTicket))
        {
            return await PasskeyTwoFactorSignIn.CompleteAsync<TUser>(httpContext, request, cancellationToken);
        }

        if (string.IsNullOrEmpty(request.CredentialJson))
        {
            return TypedResults.Problem(
                type: "Bad Request",
                title: "Invalid Credential",
                detail: "No credential was submitted by the browser.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var (assertionResult, ceremonyProblem) = await PasskeyHttp.TryPerformAsync(
            () => signInManager.PerformPasskeyAssertionAsync(request.CredentialJson));
        if (ceremonyProblem is not null)
        {
            return ceremonyProblem;
        }

        if (!assertionResult!.Succeeded || assertionResult.User is null)
        {
            return TypedResults.Problem(
                type: "Bad Request",
                title: "Invalid Credential",
                detail: "Could not sign in with the provided credential.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var updateResult = await userManager.AddOrUpdatePasskeyAsync(assertionResult.User, assertionResult.Passkey);
        if (!updateResult.Succeeded)
        {
            return TypedResults.Problem(
                type: "Bad Request",
                title: "Invalid Credential",
                detail: "Could not sign in with the provided credential.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        if (!await PasskeySignInGate.CanCompleteAsync(signInManager, assertionResult.User))
        {
            return PasskeySignInGate.Denied(PasskeySignInKind.Login, credentialId: null);
        }

        if (await PasskeyTwoFactorSignIn.ChallengeIfRequiredAsync(
                httpContext,
                signInManager,
                assertionResult.User,
                useCookies,
                useSessionCookies) is { } twoFactorChallenge)
        {
            return twoFactorChallenge;
        }

        return await SignInCompletion.CompletePasskeyAsync(
            httpContext,
            assertionResult.User,
            PasskeySignInKind.Login,
            credentialId: null,
            useCookies,
            useSessionCookies,
            cancellationToken);
    }

    private static ProblemHttpResult RegistrationNotCompleted() =>
        TypedResults.Problem(
            detail: "Unable to complete registration.",
            statusCode: StatusCodes.Status400BadRequest);

    private static async Task<bool> CanRemovePasskeyAsync(
        UserManager<TUser> userManager,
        TUser user,
        HttpContext httpContext)
        => SignInMethodPolicy.CanRemove(await SignInFactsAsync(userManager, user, httpContext), SignInMethod.Passkey);

    private static async Task<SignInMethodFacts> SignInFactsAsync(
        UserManager<TUser> userManager,
        TUser user,
        HttpContext httpContext)
    {
        var hasPassword = userManager.SupportsUserPassword && await userManager.HasPasswordAsync(user);
        var externalLoginCount = 0;
        if (userManager.SupportsUserLogin)
        {
            externalLoginCount = (await userManager.GetLoginsAsync(user)).Count;
        }

        var passkeyCount = (await userManager.GetPasskeysAsync(user)).Count;
        var emailConfirmed = userManager.SupportsUserEmail && await userManager.IsEmailConfirmedAsync(user);
        return new SignInMethodFacts(
            hasPassword,
            passkeyCount,
            externalLoginCount,
            EmailCodeSignInMap.IsMapped(httpContext.RequestServices),
            emailConfirmed);
    }
}
