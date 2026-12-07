using AuthEndpoints.SignIn;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;

namespace AuthEndpoints.Identity;

public static class IdentityApiEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps account lifecycle endpoints (register, confirm/resend, forgot/reset, manage, ReAuth,
    /// and <c>POST /manage/password</c>).
    /// Passkey reauthentication options stay mapped, including when passkey services are not registered.
    /// Compose with <see cref="MapCookieAuthEndpoints{TUser}"/>, <see cref="MapBearerAuthEndpoints{TUser}"/>,
    /// or <c>MapJwtAuthEndpoints</c> for sign-in. Call <c>UseRateLimiter()</c> and <c>UseAntiforgery()</c>.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <param name="confirmEmailEndpointName">
    /// Optional unique endpoint name for confirm-email link generation.
    /// The confirm route is mapped once per name in an app.
    /// </param>
    public static IEndpointConventionBuilder MapIdentityManagementApi<TUser>(
        this IEndpointRouteBuilder endpoints,
        string? confirmEmailEndpointName = null)
        where TUser : class, new()
    {
        return MapIdentityManagementCore<TUser>(endpoints, confirmEmailEndpointName);
    }

    private static IEndpointConventionBuilder MapIdentityManagementCore<TUser>(
        IEndpointRouteBuilder endpoints,
        string? confirmEmailEndpointName)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        var password = MapPasswordCore<TUser>(endpoints, completer: null, confirmEmailEndpointName, honorDefault: false);
        var confirm = endpoints.MapConfirmEmailEndpoints<TUser>(confirmEmailEndpointName);
        var account = endpoints.MapAccountManagementEndpoints<TUser>(
            confirmEmailEndpointName,
            alwaysMapPasskeyOptions: true);
        return new CompositeEndpointConventionBuilder(password, confirm, account);
    }

    internal static string DefaultConfirmEmailEndpointName<TUser>()
        where TUser : class
        => AuthEndpointsEndpointNames.ConfirmEmail<TUser>();

    /// <summary>
    /// Maps password register, login, forgot-password, and reset-password routes.
    /// Login finishes through <see cref="SignInCompleters.Cookie"/> unless
    /// <see cref="SignInCompletionOptions.Default"/> names a completer for this user.
    /// Also maps confirm-email when the default endpoint name is not mapped yet.
    /// </summary>
    public static IEndpointConventionBuilder MapPasswordEndpoints<TUser>(this IEndpointRouteBuilder endpoints)
        where TUser : class, new()
    {
        return MapPasswordCore<TUser>(
            endpoints,
            SignInCompleters.Cookie,
            confirmEmailEndpointName: null,
            honorDefault: true);
    }

    /// <summary>
    /// Maps password routes and finishes <c>POST /login</c> with the built-in completer for <paramref name="session"/>.
    /// A session always maps <c>POST /login</c>.
    /// </summary>
    public static IEndpointConventionBuilder MapPasswordEndpoints<TUser>(
        this IEndpointRouteBuilder endpoints,
        AuthEndpointsSession session,
        string? confirmEmailEndpointName = null)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        return MapPasswordCore<TUser>(
            endpoints,
            SignInCompleterMap.FromSession(session),
            confirmEmailEndpointName,
            honorDefault: false);
    }

    /// <summary>
    /// Maps password routes and finishes <c>POST /login</c> with the keyed completer <paramref name="completer"/>.
    /// A completer name always maps <c>POST /login</c>.
    /// </summary>
    public static IEndpointConventionBuilder MapPasswordEndpoints<TUser>(
        this IEndpointRouteBuilder endpoints,
        string completer,
        string? confirmEmailEndpointName = null)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(completer);
        return MapPasswordCore<TUser>(
            endpoints,
            completer,
            confirmEmailEndpointName,
            honorDefault: false);
    }

    private static IEndpointConventionBuilder MapPasswordCore<TUser>(
        IEndpointRouteBuilder endpoints,
        string? completer,
        string? confirmEmailEndpointName,
        bool honorDefault)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        AuthEndpointsFeatures.Require(
            AuthEndpointsFeatures.For(endpoints).Password.Bundle,
            "AddPasswordEndpoints",
            "MapPasswordEndpoints");

        confirmEmailEndpointName ??= AuthEndpointsEndpointNames.ConfirmEmail<TUser>();

        var signUp = PasswordEndpointRouteBuilderExtensions.MapPasswordSignUpCore<TUser>(
            endpoints,
            confirmEmailEndpointName,
            nameof(MapPasswordEndpoints),
            warn: false);
        // MapIdentityManagementApi passes no completer: a session map owns its POST /login.
        var signIn = completer is null
            ? EmptyEndpointConventionBuilder.Instance
            : PasswordEndpointRouteBuilderExtensions.MapPasswordSignInCore<TUser>(
                endpoints,
                completer,
                nameof(MapPasswordEndpoints),
                warn: false,
                honorDefault: honorDefault);
        var recovery = PasswordEndpointRouteBuilderExtensions.MapPasswordRecoveryCore<TUser>(
            endpoints,
            nameof(MapPasswordEndpoints),
            warn: false);
        return new CompositeEndpointConventionBuilder(signUp, signIn, recovery);
    }

    /// <summary>
    /// Maps Identity bearer sign-in endpoints (login, refresh, logout).
    /// Pair with <see cref="MapIdentityManagementApi{TUser}"/> or <see cref="MapPasswordEndpoints{TUser}(IEndpointRouteBuilder)"/> for register.
    /// Call <see cref="ServiceCollectionExtensions.AddBearerAuthEndpoints"/> and <c>UseRateLimiter()</c>.
    /// </summary>
    public static IEndpointConventionBuilder MapBearerAuthEndpoints<TUser>(this IEndpointRouteBuilder endpoints)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        AuthEndpointsFeatures.Require(
            AuthEndpointsFeatures.For(endpoints).Password.Bundle,
            "AddPasswordEndpoints",
            "MapBearerAuthEndpoints");

        var login = PasswordEndpointRouteBuilderExtensions.MapPasswordSignInCore<TUser>(
            endpoints,
            SignInCompleters.IdentityBearer,
            nameof(MapBearerAuthEndpoints),
            warn: false,
            honorDefault: false);
        var session = endpoints.MapBearerSessionEndpoints<TUser>();
        return new CompositeEndpointConventionBuilder(login, session);
    }

    /// <summary>
    /// Maps <c>POST /refresh</c> and signed-in <c>POST /logout</c> for Identity bearer sessions.
    /// </summary>
    public static IEndpointConventionBuilder MapBearerSessionEndpoints<TUser>(this IEndpointRouteBuilder endpoints)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        AuthEndpointsFeatures.Require(
            AuthEndpointsFeatures.For(endpoints).Sessions.IdentityBearer,
            "AddBearerSessionEndpoints",
            "MapBearerSessionEndpoints");

        var routeGroup = endpoints.MapGroup("");
        IdentityEndpointRoutes.MapBearerSession<TUser>(routeGroup, nameof(MapBearerSessionEndpoints));
        return routeGroup;
    }

    /// <summary>
    /// Maps Identity cookie sign-in endpoints (login, logout, csrfToken).
    /// Pair with <see cref="MapIdentityManagementApi{TUser}"/> for register/manage.
    /// Call <see cref="ServiceCollectionExtensions.AddCookieAuthEndpoints"/> and <c>UseRateLimiter()</c>.
    /// </summary>
    public static IEndpointConventionBuilder MapCookieAuthEndpoints<TUser>(this IEndpointRouteBuilder endpoints)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        AuthEndpointsFeatures.Require(
            AuthEndpointsFeatures.For(endpoints).Password.Bundle,
            "AddPasswordEndpoints",
            "MapCookieAuthEndpoints");

        var login = PasswordEndpointRouteBuilderExtensions.MapPasswordSignInCore<TUser>(
            endpoints,
            SignInCompleters.Cookie,
            nameof(MapCookieAuthEndpoints),
            warn: false,
            honorDefault: false);
        var session = endpoints.MapCookieSessionEndpoints<TUser>();
        return new CompositeEndpointConventionBuilder(login, session);
    }

    /// <summary>
    /// Maps signed-in <c>POST /logout</c> and <c>GET /csrfToken</c> for application-cookie sessions.
    /// </summary>
    public static IEndpointConventionBuilder MapCookieSessionEndpoints<TUser>(this IEndpointRouteBuilder endpoints)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        AuthEndpointsFeatures.Require(
            AuthEndpointsFeatures.For(endpoints).Sessions.Cookie,
            "AddCookieSessionEndpoints",
            "MapCookieSessionEndpoints");

        var routeGroup = endpoints.MapGroup("");
        IdentityEndpointRoutes.MapCookieSession<TUser>(routeGroup, nameof(MapCookieSessionEndpoints));
        return routeGroup;
    }
}
