using System.Diagnostics.CodeAnalysis;
using AuthEndpoints.ReAuth;
using AuthEndpoints.SignIn;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthEndpoints.Identity;

public static class AuthEndpointsIdentityServiceCollectionExtensions
{
    /// <summary>
    /// Registers Identity API endpoints, default token providers, authorization, and antiforgery. It registers no stores:
    /// add them to the returned builder, for example Identity's <c>AddEntityFrameworkStores&lt;TContext&gt;()</c>, or
    /// register your own <c>IUserStore&lt;TUser&gt;</c>.
    /// <see cref="SignInOptions.RequireConfirmedAccount"/> and <see cref="UserOptions.RequireUniqueEmail"/> default to
    /// <see langword="true"/>, and <see cref="StoreOptions.SchemaVersion"/> defaults to <see cref="IdentitySchemaVersions.Version3"/>.
    /// The <paramref name="configure"/> callback runs after those defaults.
    /// A later call for the same <typeparamref name="TUser"/> applies <paramref name="configure"/> through
    /// options configuration and does not reset <see cref="SignInOptions.RequireConfirmedAccount"/>.
    /// </summary>
    public static IdentityBuilder AddAuthEndpointsIdentity<TUser>(
        this IServiceCollection services,
        Action<IdentityOptions>? configure = null)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(services);

        if (services.Any(descriptor => descriptor.ServiceType == typeof(AuthEndpointsIdentityMarker<TUser>)))
        {
            if (configure is not null)
            {
                services.Configure(configure);
            }

            return ExistingBuilder(typeof(TUser), services);
        }

        services.AddSingleton<AuthEndpointsIdentityMarker<TUser>>();
        ReAuthUserType.Add<TUser>(services);
        SignInCompleterRegistry.AddIdentityCompleters(services);

        var identityBuilder = services.AddIdentityApiEndpoints<TUser>(identity =>
        {
            identity.SignIn.RequireConfirmedAccount = true;
            // The email is the sign-in name and the recovery address, so no two accounts may share it.
            identity.User.RequireUniqueEmail = true;
            identity.Stores.SchemaVersion = IdentitySchemaVersions.Version3;
            configure?.Invoke(identity);
        });

        identityBuilder.AddDefaultTokenProviders();
        services.AddAuthEndpointsAuthorizationAndAntiforgery();
        return identityBuilder;
    }

    // A repeated call returns a builder for what is already registered, with the role type of the RoleManager<TRole>
    // there, if any.
    [UnconditionalSuppressMessage(
        "Trimming",
        "IL2062",
        Justification = "The role type comes from a RoleManager<TRole> registration made through IdentityBuilder.AddRoles<TRole>, which keeps TRole's public constructors.")]
    private static IdentityBuilder ExistingBuilder(Type userType, IServiceCollection services)
    {
        var roleType = services
            .Select(descriptor => descriptor.ServiceType)
            .FirstOrDefault(type => type.IsGenericType && type.GetGenericTypeDefinition() == typeof(RoleManager<>))
            ?.GetGenericArguments()[0];
        return roleType is null
            ? new IdentityBuilder(userType, services)
            : new IdentityBuilder(userType, roleType, services);
    }
}

internal sealed class AuthEndpointsIdentityMarker<TUser>
    where TUser : class;
