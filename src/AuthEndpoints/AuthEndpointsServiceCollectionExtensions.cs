using System.Diagnostics.CodeAnalysis;
using AuthEndpoints.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace AuthEndpoints;

/// <summary>Registered by <c>AddAuthEndpoints</c> so <c>MapAuthEndpoints</c> can check it ran.</summary>
internal sealed class AuthEndpointsRegistration;

public static class AuthEndpointsServiceCollectionExtensions
{
    /// <summary>
    /// Registers Identity, the cookie session, and account management, and returns a builder that adds storage and
    /// sign-in methods: <see cref="AuthEndpointsBuilder.AddPassword"/>, <see cref="AuthEndpointsBuilder.AddPasskeys"/>,
    /// and <see cref="AuthEndpointsBuilder.AddEmailCode"/>.
    /// <c>MapAuthEndpoints</c> maps exactly what was added.
    /// Hosts must also call <c>UseAuthEndpoints</c>, and in Production register a real <c>IEmailSender&lt;TUser&gt;</c>.
    /// </summary>
    /// <remarks>
    /// Add storage with a store package, for example <c>AddEntityFrameworkStores&lt;TContext&gt;()</c> from
    /// AuthEndpoints.EntityFrameworkCore. For roles, call <see cref="AuthEndpointsBuilder.AddRoles{TRole}"/> before it.
    /// The builder is a shortcut over the <c>Add*Endpoints</c> building blocks. A host can mix the two:
    /// <c>MapAuthEndpoints</c> maps whatever is registered, whichever way it was added.
    /// </remarks>
    public static AuthEndpointsBuilder AddAuthEndpoints<TUser>(
        this IServiceCollection services,
        Action<AuthEndpointsOptions>? configure = null)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(services);
        return new AuthEndpointsBuilder<TUser>(services, AddCore<TUser>(services, configure));
    }

    /// <summary>
    /// Same as <see cref="AddAuthEndpoints{TUser}"/>, with the user's key type given at compile time. Store packages then
    /// close their generic store types over <typeparamref name="TKey"/> directly: AuthEndpoints.EntityFrameworkCore
    /// registers <c>UserOnlyStore&lt;TUser, TContext, TKey&gt;</c> itself instead of finding the key type by reflection.
    /// Use it in apps published with Native AOT. For roles, use <see cref="AddAuthEndpoints{TUser, TRole, TKey}"/>.
    /// </summary>
    /// <typeparam name="TUser">The Identity user type.</typeparam>
    /// <typeparam name="TKey">The key type of <typeparamref name="TUser"/>, for example <see cref="Guid"/> or <see cref="string"/>.</typeparam>
    public static AuthEndpointsBuilder AddAuthEndpoints<TUser, TKey>(
        this IServiceCollection services,
        Action<AuthEndpointsOptions>? configure = null)
        where TUser : IdentityUser<TKey>, new()
        where TKey : IEquatable<TKey>
    {
        ArgumentNullException.ThrowIfNull(services);
        return new AuthEndpointsBuilder<TUser, TKey>(services, AddCore<TUser>(services, configure));
    }

    /// <summary>
    /// Same as <see cref="AddAuthEndpoints{TUser, TKey}"/> followed by <see cref="AuthEndpointsBuilder.AddRoles{TRole}"/>,
    /// with the role type given at compile time. AuthEndpoints.EntityFrameworkCore then registers
    /// <c>UserStore&lt;TUser, TRole, TContext, TKey&gt;</c> and <c>RoleStore&lt;TRole, TContext, TKey&gt;</c> itself.
    /// Use it in apps with roles that are published with Native AOT.
    /// </summary>
    /// <typeparam name="TUser">The Identity user type.</typeparam>
    /// <typeparam name="TRole">The Identity role type.</typeparam>
    /// <typeparam name="TKey">The key type of <typeparamref name="TUser"/> and <typeparamref name="TRole"/>.</typeparam>
    public static AuthEndpointsBuilder AddAuthEndpoints<TUser, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TRole, TKey>(
        this IServiceCollection services,
        Action<AuthEndpointsOptions>? configure = null)
        where TUser : IdentityUser<TKey>, new()
        where TRole : IdentityRole<TKey>
        where TKey : IEquatable<TKey>
    {
        ArgumentNullException.ThrowIfNull(services);
        return new AuthEndpointsBuilder<TUser, TRole, TKey>(services, AddCore<TUser>(services, configure))
            .AddRoles<TRole>();
    }

    private static IdentityBuilder AddCore<TUser>(IServiceCollection services, Action<AuthEndpointsOptions>? configure)
        where TUser : class, new()
    {
        services.TryAddSingleton<AuthEndpointsRegistration>();
        var options = services.AddOptions<AuthEndpointsOptions>().ValidateOnStart();
        if (configure is not null)
        {
            options.Configure(configure);
        }

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<AuthEndpointsOptions>, AuthEndpointsOptionsValidator>());
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<AuthEndpointsOptions>, AuthEndpointsEmailSenderValidator<TUser>>());

        var identity = services.AddAuthEndpointsIdentity<TUser>();
        services.AddCookieSessionEndpoints();
        services.AddAccountManagementEndpoints();
        return identity;
    }
}
