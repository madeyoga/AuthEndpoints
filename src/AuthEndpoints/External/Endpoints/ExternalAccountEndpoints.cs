using System.Security.Claims;
using AuthEndpoints.EmailCode;
using AuthEndpoints.SignIn;
using SignInMethod = AuthEndpoints.SignInMethod;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.DependencyInjection;

namespace AuthEndpoints.External.OAuth;

internal static class ExternalAccountEndpoints<TUser>
    where TUser : class, new()
{
    /// <summary>
    /// Lists every registered <see cref="IExternalAuthProvider"/> in registration order.
    /// The display name comes from the authentication scheme and falls back to the scheme name.
    /// Returns an empty array when no provider is registered.
    /// </summary>
    public static async Task<IResult> ListProviders(
        IEnumerable<IExternalAuthProvider> providers,
        IAuthenticationSchemeProvider schemes)
    {
        var items = new List<ExternalProviderListItem>();
        foreach (var provider in providers)
        {
            var scheme = await schemes.GetSchemeAsync(provider.Scheme);
            var displayName = string.IsNullOrWhiteSpace(scheme?.DisplayName) ? provider.Scheme : scheme.DisplayName;
            items.Add(new ExternalProviderListItem(provider.Scheme, displayName));
        }

        return Results.Ok(items);
    }

    // Keep a parameter besides HttpContext: a method taking only HttpContext binds to MapGet(string, RequestDelegate),
    // which ignores the returned result.
    public static async Task<IResult> ListLogins(ClaimsPrincipal principal, HttpContext httpContext)
    {
        var userManager = httpContext.RequestServices.GetRequiredService<UserManager<TUser>>();
        var user = await userManager.GetUserAsync(principal);
        if (user is null)
        {
            return Results.Unauthorized();
        }

        var logins = await userManager.GetLoginsAsync(user);
        return Results.Ok(logins.Select(l => new ExternalLoginListItem(l.LoginProvider, l.ProviderKey, l.ProviderDisplayName)).ToList());
    }

    public static async Task<IResult> StartLink(
        string scheme,
        [FromQuery] string? returnUrl,
        HttpContext context,
        LinkGenerator linkGenerator,
        SignInManager<TUser> signInManager,
        UserManager<TUser> userManager,
        IEnumerable<IExternalAuthProvider> providers)
    {
        if (context.User.Identity?.IsAuthenticated != true)
        {
            return Results.Unauthorized();
        }

        var user = await userManager.GetUserAsync(context.User);
        if (user is null)
        {
            return Results.Unauthorized();
        }

        var provider = providers.FirstOrDefault(p => string.Equals(p.Scheme, scheme, StringComparison.Ordinal));
        if (provider is null)
        {
            return Results.Problem(detail: $"Unknown external provider scheme '{scheme}'.", statusCode: StatusCodes.Status400BadRequest);
        }

        var callbackName = LinkCallbackEndpointName(provider.Scheme);
        var callbackPath = linkGenerator.GetPathByName(context, callbackName);
        if (string.IsNullOrEmpty(callbackPath))
        {
            return Results.Problem(
                detail: $"Link callback endpoint '{callbackName}' was not found. Call MapExternalAccountEndpoints.",
                statusCode: StatusCodes.Status500InternalServerError);
        }

        var redirectUri = string.IsNullOrEmpty(returnUrl)
            ? callbackPath
            : $"{callbackPath}?returnUrl={Uri.EscapeDataString(returnUrl)}";

        var userId = await userManager.GetUserIdAsync(user);
        var properties = signInManager.ConfigureExternalAuthenticationProperties(provider.Scheme, redirectUri, userId);
        return Results.Challenge(properties, [provider.Scheme]);
    }

    public static async Task<IResult> LinkCallback(
        string scheme,
        [FromQuery] string? returnUrl,
        [FromQuery] string? error,
        [FromQuery] string? error_description,
        SignInManager<TUser> signInManager,
        UserManager<TUser> userManager,
        IOptions<ExternalAuthOptions> options,
        HttpContext httpContext)
    {
        var opts = options.Value;

        if (!string.IsNullOrEmpty(error))
        {
            return await FailAsync(
                httpContext,
                opts,
                error,
                error_description ?? "The external provider returned an error.",
                StatusCodes.Status400BadRequest);
        }

        var user = await userManager.GetUserAsync(httpContext.User);
        if (user is null)
        {
            await httpContext.SignOutAsync(IdentityConstants.ExternalScheme);
            return Results.Unauthorized();
        }

        var userId = await userManager.GetUserIdAsync(user);
        var info = await signInManager.GetExternalLoginInfoAsync(userId);
        if (info is null)
        {
            return await FailAsync(
                httpContext,
                opts,
                "external_login_info_missing",
                "External login information was not found.",
                StatusCodes.Status400BadRequest);
        }

        if (!string.Equals(info.LoginProvider, scheme, StringComparison.Ordinal))
        {
            return await FailAsync(
                httpContext,
                opts,
                "provider_mismatch",
                "External login provider does not match the link route.",
                StatusCodes.Status400BadRequest);
        }

        if (opts.RequireVerifiedEmail && !ExternalEmailClaims.IsEmailVerified(info.Principal))
        {
            return await FailAsync(
                httpContext,
                opts,
                "email_unverified",
                "The external provider did not return a verified email.",
                StatusCodes.Status400BadRequest);
        }

        var result = await userManager.AddLoginAsync(user, info);
        if (!result.Succeeded)
        {
            return await FailAsync(
                httpContext,
                opts,
                "login_link_failed",
                string.Join(" ", result.Errors.Select(e => e.Description)),
                StatusCodes.Status400BadRequest);
        }

        await httpContext.SignOutAsync(IdentityConstants.ExternalScheme);

        var redirectUrl = ExternalAuthReturnUrl.Resolve(
            returnUrl,
            opts.DefaultReturnUrl,
            opts.AllowedReturnUrlOrigins.ToList());

        return Results.Redirect(redirectUrl);
    }

    public static async Task<IResult> RemoveLogin(
        [FromRoute] string loginProvider,
        [FromRoute] string providerKey,
        IOptions<IdentityOptions> identityOptions,
        HttpContext httpContext)
    {
        var userManager = httpContext.RequestServices.GetRequiredService<UserManager<TUser>>();
        var signInManager = httpContext.RequestServices.GetRequiredService<SignInManager<TUser>>();
        var user = await userManager.GetUserAsync(httpContext.User);
        if (user is null)
        {
            return Results.Unauthorized();
        }

        var logins = await userManager.GetLoginsAsync(user);
        var exists = logins.Any(login =>
            string.Equals(login.LoginProvider, loginProvider, StringComparison.Ordinal)
            && string.Equals(login.ProviderKey, providerKey, StringComparison.Ordinal));
        if (!exists)
        {
            return Results.NotFound();
        }

        var passkeyCount = await CountPasskeysAsync(userManager, identityOptions.Value, user);

        var hasPassword = await userManager.HasPasswordAsync(user);
        var emailConfirmed = userManager.SupportsUserEmail && await userManager.IsEmailConfirmedAsync(user);
        if (!SignInMethodPolicy.CanRemove(
                new SignInMethodFacts(
                    hasPassword,
                    passkeyCount,
                    logins.Count,
                    EmailCodeSignInMap.IsMapped(httpContext.RequestServices),
                    emailConfirmed),
                SignInMethod.External))
        {
            return Results.Problem(
                title: "last_signin_method",
                detail: "Cannot remove the last sign-in method.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await userManager.RemoveLoginAsync(user, loginProvider, providerKey);
        if (!result.Succeeded)
        {
            return Results.Problem(
                detail: string.Join(" ", result.Errors.Select(e => e.Description)),
                statusCode: StatusCodes.Status400BadRequest);
        }

        await signInManager.RefreshSignInAsync(user);
        return Results.NoContent();
    }

    internal static string LinkCallbackEndpointName(string scheme) => $"ExternalLinkCallback-{scheme}";

    /// <summary>
    /// EF stores report passkey support while <see cref="StoreOptions.SchemaVersion"/> is still below
    /// <see cref="IdentitySchemaVersions.Version3"/>, then <see cref="UserManager{TUser}.GetPasskeysAsync"/> throws.
    /// Unlink treats that as zero passkeys so a host that has not opted into passkeys can still remove a login.
    /// </summary>
    private static async Task<int> CountPasskeysAsync(
        UserManager<TUser> userManager,
        IdentityOptions identityOptions,
        TUser user)
    {
        if (!userManager.SupportsUserPasskey)
        {
            return 0;
        }

        var schema = identityOptions.Stores.SchemaVersion;
        if (schema is null || schema < IdentitySchemaVersions.Version3)
        {
            return 0;
        }

        return (await userManager.GetPasskeysAsync(user)).Count;
    }

    private static async Task<IResult> FailAsync(
        HttpContext httpContext,
        ExternalAuthOptions options,
        string error,
        string description,
        int statusCode)
    {
        await httpContext.SignOutAsync(IdentityConstants.ExternalScheme);
        return ExternalAuthErrorResults.Create(httpContext, options, error, description, statusCode);
    }
}

public sealed record ExternalLoginListItem(string LoginProvider, string ProviderKey, string? ProviderDisplayName);

public sealed record ExternalProviderListItem(string Scheme, string DisplayName);
