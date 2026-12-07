using System.Runtime.CompilerServices;
using AuthEndpoints.EmailCode;
using AuthEndpoints.Identity;
using AuthEndpoints.Internal;
using AuthEndpoints.Jwt;
using AuthEndpoints.Sessions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AuthEndpoints;

public static class EntityFrameworkCoreServiceCollectionExtensions
{
    /// <summary>
    /// Stores everything in <typeparamref name="TContext"/>: the ASP.NET Core Identity EF stores (users, and roles when
    /// <see cref="AuthEndpointsBuilder.AddRoles{TRole}"/> was called first), and the AuthEndpoints stores for email codes,
    /// refresh tokens and active sessions.
    /// </summary>
    /// <remarks>
    /// Map the tables you use in <typeparamref name="TContext"/>'s <c>OnModelCreating</c>: <c>UseEmailCodes()</c> with
    /// email code, <c>UseRefreshToken()</c> with JWT, and <c>UseActiveSessions()</c> with active sessions.
    /// A feature whose table is not mapped fails when its endpoints are mapped.
    /// <para>
    /// After <c>AddAuthEndpoints&lt;TUser, TKey&gt;()</c> (or <c>&lt;TUser, TRole, TKey&gt;</c>), the Identity stores are
    /// registered directly: <c>UserOnlyStore&lt;TUser, TContext, TKey&gt;</c>, or <c>UserStore&lt;TUser, TRole, TContext, TKey&gt;</c>
    /// and <c>RoleStore&lt;TRole, TContext, TKey&gt;</c>. That works with Native AOT. After <c>AddAuthEndpoints&lt;TUser&gt;()</c>,
    /// Identity's <c>AddEntityFrameworkStores</c> finds the key type at runtime, which Native AOT does not support.
    /// A user or role store registered before this call is kept.
    /// </para>
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// <typeparamref name="TContext"/> stores users with a different key type; or, under Native AOT, the store types can
    /// only be found at runtime. The message names the overload or registration to use instead.
    /// </exception>
    public static AuthEndpointsBuilder AddEntityFrameworkStores<TContext>(this AuthEndpointsBuilder builder)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddStores(new EntityFrameworkStores<TContext>());
    }

    /// <summary>
    /// Registers the AuthEndpoints EF stores for the <c>Add*Endpoints</c> building blocks: <see cref="IEmailCodeStore"/>,
    /// <see cref="IRefreshTokenStore"/>, <see cref="IActiveSessionStore"/> and
    /// <see cref="IUserCreateFailureHandler{TUser}"/>. Register the Identity stores separately, for example
    /// <c>services.AddAuthEndpointsIdentity&lt;TUser&gt;().AddEntityFrameworkStores&lt;TContext&gt;()</c>.
    /// With the <c>AddAuthEndpoints</c> builder, call <see cref="AddEntityFrameworkStores{TContext}"/> instead.
    /// </summary>
    public static IServiceCollection AddAuthEndpointsEntityFrameworkStores<TUser, TContext>(this IServiceCollection services)
        where TUser : class
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<IEmailCodeStore>(sp => new EmailCodeStore<TContext>(sp.GetRequiredService<TContext>()));
        services.TryAddScoped<IRefreshTokenStore>(sp => new RefreshTokenStore<TContext>(sp.GetRequiredService<TContext>()));
        services.TryAddScoped<IActiveSessionStore>(sp => new ActiveSessionStore<TContext>(sp.GetRequiredService<TContext>()));
        services.TryAddScoped<IUserCreateFailureHandler<TUser>>(sp =>
            new EntityFrameworkUserCreateFailureHandler<TUser, TContext>(sp.GetRequiredService<TContext>()));
        return services;
    }

    // IdentityRole<Guid> rather than IdentityRole`1, for error messages.
    private static string Display(Type type) => type.IsGenericType
        ? $"{type.Name[..type.Name.IndexOf('`')]}<{string.Join(", ", type.GenericTypeArguments.Select(Display))}>"
        : type.Name;

    private sealed class EntityFrameworkStores<TContext> : AuthEndpointsStores
        where TContext : DbContext
    {
        public override void Register<TUser>(IServiceCollection services, IdentityBuilder identity)
        {
            AddIdentityStores(services, identity, () =>
            {
                var key = Display(TypeHelper.FindKeyType(typeof(TUser)));
                var overload = identity.RoleType is { } role
                    ? $"AddAuthEndpoints<{Display(typeof(TUser))}, {Display(role)}, {key}>()"
                    : $"AddAuthEndpoints<{Display(typeof(TUser))}, {key}>()";
                return $"Call {overload} instead of AddAuthEndpoints<{Display(typeof(TUser))}>().";
            });
            services.AddAuthEndpointsEntityFrameworkStores<TUser, TContext>();
        }

        public override void Register<TUser, TKey>(IServiceCollection services, IdentityBuilder identity)
        {
            if (identity.RoleType is { } role)
            {
                // AddRoles<TRole>() does not require IdentityRole<TKey>, so RoleStore<TRole, TContext, TKey> cannot be named here.
                AddIdentityStores(services, identity, () =>
                    $"Call AddAuthEndpoints<{Display(typeof(TUser))}, {Display(role)}, {Display(typeof(TKey))}>() instead of AddRoles<{Display(role)}>().");
            }
            else if (IdentityEntities.AreDefault<TKey>(typeof(TContext), roles: false))
            {
                services.TryAddScoped<IUserStore<TUser>, UserOnlyStore<TUser, TContext, TKey>>();
            }
            else
            {
                AddIdentityStores(services, identity, () => CustomEntitiesFix<TUser>(identity));
            }

            services.AddAuthEndpointsEntityFrameworkStores<TUser, TContext>();
        }

        public override void Register<TUser, TRole, TKey>(IServiceCollection services, IdentityBuilder identity)
        {
            if (IdentityEntities.AreDefault<TKey>(typeof(TContext), roles: true))
            {
                services.TryAddScoped<IUserStore<TUser>, UserStore<TUser, TRole, TContext, TKey>>();
                services.TryAddScoped<IRoleStore<TRole>, RoleStore<TRole, TContext, TKey>>();
            }
            else
            {
                AddIdentityStores(services, identity, () => CustomEntitiesFix<TUser>(identity));
            }

            services.AddAuthEndpointsEntityFrameworkStores<TUser, TContext>();
        }

        // Identity's AddEntityFrameworkStores builds the store types with MakeGenericType. Keep it for the cases a
        // compile-time type cannot cover, and only where dynamic code runs. Under Native AOT, stores the host registered
        // itself are enough; otherwise fail here with the fix rather than at the first request.
        private static void AddIdentityStores(IServiceCollection services, IdentityBuilder identity, Func<string> fix)
        {
            if (RuntimeFeature.IsDynamicCodeSupported)
            {
                identity.AddEntityFrameworkStores<TContext>();
                return;
            }

            if (IdentityEntities.StoresRegistered(services, identity))
            {
                return;
            }

            throw new InvalidOperationException(
                $"AddEntityFrameworkStores<{Display(typeof(TContext))}>() cannot pick the Identity store types without dynamic code (Native AOT). {fix()}");
        }

        private static string CustomEntitiesFix<TUser>(IdentityBuilder identity)
        {
            var roleStore = identity.RoleType is { } role ? $" and IRoleStore<{Display(role)}>" : "";
            return $"{Display(typeof(TContext))} maps its own Identity entity types. Register IUserStore<{Display(typeof(TUser))}>{roleStore} before AddEntityFrameworkStores.";
        }
    }

    /// <summary>
    /// Whether a context uses Identity's default entity types, so <c>UserOnlyStore&lt;TUser, TContext, TKey&gt;</c> and
    /// <c>UserStore&lt;TUser, TRole, TContext, TKey&gt;</c> are the stores Identity's <c>AddEntityFrameworkStores</c> would pick.
    /// </summary>
    private static class IdentityEntities
    {
        public static bool AreDefault<TKey>(Type context, bool roles)
            where TKey : IEquatable<TKey>
        {
            // Identity reads the entity types from these bases, and uses the defaults when the context has neither.
            var identityContext = roles
                ? TypeHelper.FindGenericBaseType(context, typeof(IdentityDbContext<,,,,,,,,>))
                : TypeHelper.FindGenericBaseType(context, typeof(IdentityUserContext<,,,,,>));
            if (identityContext is null)
            {
                return true;
            }

            Type[] expected = roles
                ?
                [
                    typeof(TKey), typeof(IdentityUserClaim<TKey>), typeof(IdentityUserRole<TKey>), typeof(IdentityUserLogin<TKey>),
                    typeof(IdentityRoleClaim<TKey>), typeof(IdentityUserToken<TKey>), typeof(IdentityUserPasskey<TKey>),
                ]
                :
                [
                    typeof(TKey), typeof(IdentityUserClaim<TKey>), typeof(IdentityUserLogin<TKey>), typeof(IdentityUserToken<TKey>),
                    typeof(IdentityUserPasskey<TKey>),
                ];
            var arguments = identityContext.GenericTypeArguments.Skip(roles ? 2 : 1).ToArray();
            if (arguments[0] != typeof(TKey))
            {
                throw new InvalidOperationException(
                    $"{Display(context)} stores users keyed by {Display(arguments[0])}, but AddAuthEndpoints was given {Display(typeof(TKey))}. Use the same key type.");
            }

            return arguments.SequenceEqual(expected);
        }

        public static bool StoresRegistered(IServiceCollection services, IdentityBuilder identity)
        {
            return Registered(typeof(IUserStore<>), identity.UserType)
                && (identity.RoleType is null || Registered(typeof(IRoleStore<>), identity.RoleType));

            bool Registered(Type store, Type entity) => services.Any(descriptor =>
                descriptor.ServiceType.IsGenericType
                && descriptor.ServiceType.GetGenericTypeDefinition() == store
                && descriptor.ServiceType.GenericTypeArguments[0] == entity);
        }
    }
}
