using AuthEndpoints.SignIn;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.Identity;

public static class PasswordEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps <c>POST /register</c> and ensures confirm-email when that endpoint name is not mapped yet.
    /// Shared: register does not start a session. Mount it once, at the root or <c>sharedPath</c>.
    /// </summary>
    public static IEndpointConventionBuilder MapPasswordSignUpEndpoints<TUser>(
        this IEndpointRouteBuilder endpoints,
        string? confirmEmailEndpointName = null)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        return MapPasswordSignUpCore<TUser>(
            endpoints,
            confirmEmailEndpointName,
            nameof(MapPasswordSignUpEndpoints),
            warn: true);
    }

    /// <summary>
    /// Maps <c>POST /login</c> for the cookie session.
    /// Finishes through <see cref="SignInCompleters.Cookie"/> unless
    /// <see cref="SignInCompletionOptions.Default"/> names a completer.
    /// Per session: call it on each session prefix.
    /// </summary>
    public static IEndpointConventionBuilder MapPasswordSignInEndpoints<TUser>(this IEndpointRouteBuilder endpoints)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        return MapPasswordSignInCore<TUser>(
            endpoints,
            SignInCompleters.Cookie,
            nameof(MapPasswordSignInEndpoints),
            warn: true,
            honorDefault: true);
    }

    /// <summary>
    /// Maps <c>POST /login</c> and finishes it with the built-in completer for <paramref name="session"/>.
    /// </summary>
    public static IEndpointConventionBuilder MapPasswordSignInEndpoints<TUser>(
        this IEndpointRouteBuilder endpoints,
        AuthEndpointsSession session)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        return MapPasswordSignInCore<TUser>(
            endpoints,
            SignInCompleterMap.FromSession(session),
            nameof(MapPasswordSignInEndpoints),
            warn: true,
            honorDefault: false);
    }

    /// <summary>
    /// Maps <c>POST /login</c> and finishes it with the keyed completer <paramref name="completer"/>.
    /// </summary>
    public static IEndpointConventionBuilder MapPasswordSignInEndpoints<TUser>(
        this IEndpointRouteBuilder endpoints,
        string completer)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(completer);
        return MapPasswordSignInCore<TUser>(
            endpoints,
            completer,
            nameof(MapPasswordSignInEndpoints),
            warn: true,
            honorDefault: false);
    }

    /// <summary>
    /// Maps <c>POST /forgotPassword</c> and <c>POST /resetPassword</c>.
    /// Shared: recovery does not start a session.
    /// </summary>
    public static IEndpointConventionBuilder MapPasswordRecoveryEndpoints<TUser>(this IEndpointRouteBuilder endpoints)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        return MapPasswordRecoveryCore<TUser>(endpoints, nameof(MapPasswordRecoveryEndpoints), warn: true);
    }

    internal static IEndpointConventionBuilder MapPasswordSignUpCore<TUser>(
        IEndpointRouteBuilder endpoints,
        string? confirmEmailEndpointName,
        string mapMethod,
        bool warn)
        where TUser : class, new()
    {
        if (warn)
        {
            AuthEndpointsFeatures.Require(
                AuthEndpointsFeatures.For(endpoints).Password.CanSignUp,
                "AddPasswordSignUpEndpoints",
                mapMethod);
        }

        confirmEmailEndpointName ??= AuthEndpointsEndpointNames.ConfirmEmail<TUser>();
        var group = endpoints.MapGroup("");
        IdentityEndpointRoutes.MapRegister<TUser>(group, confirmEmailEndpointName, mapMethod);
        group.MapConfirmEmailEndpoints<TUser>(confirmEmailEndpointName);
        return group;
    }

    /// <summary>
    /// Maps <c>POST /login</c> through the shared password sign-in, finished by <paramref name="completer"/>.
    /// With <paramref name="honorDefault"/>, a configured <see cref="SignInCompletionOptions.Default"/> wins.
    /// </summary>
    internal static IEndpointConventionBuilder MapPasswordSignInCore<TUser>(
        IEndpointRouteBuilder endpoints,
        string completer,
        string mapMethod,
        bool warn,
        bool honorDefault)
        where TUser : class, new()
    {
        if (warn)
        {
            AuthEndpointsFeatures.Require(
                AuthEndpointsFeatures.For(endpoints).Password.CanSignIn,
                "AddPasswordSignInEndpoints",
                mapMethod);
        }

        if (honorDefault)
        {
            var configured = endpoints.ServiceProvider.GetService<IOptions<SignInCompletionOptions>>()?.Value.Default;
            if (!string.IsNullOrWhiteSpace(configured))
            {
                completer = configured;
            }
        }

        var group = endpoints.MapGroup("");
        IdentityEndpointRoutes.MapPasswordLogin<TUser>(group, completer, mapMethod);
        return group;
    }

    internal static IEndpointConventionBuilder MapPasswordRecoveryCore<TUser>(
        IEndpointRouteBuilder endpoints,
        string mapMethod,
        bool warn)
        where TUser : class, new()
    {
        if (warn)
        {
            AuthEndpointsFeatures.Require(
                AuthEndpointsFeatures.For(endpoints).Password.CanRecover,
                "AddPasswordRecoveryEndpoints",
                mapMethod);
        }

        var group = endpoints.MapGroup("");
        IdentityEndpointRoutes.MapForgotPassword<TUser>(group, mapMethod);
        IdentityEndpointRoutes.MapResetPassword<TUser>(group, mapMethod);
        return group;
    }
}

