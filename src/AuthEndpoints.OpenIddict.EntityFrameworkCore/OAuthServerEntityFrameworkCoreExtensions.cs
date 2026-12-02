using System.Diagnostics.CodeAnalysis;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AuthEndpoints.OpenIddict;

public static class OAuthServerEntityFrameworkCoreExtensions
{
    /// <summary>
    /// Stores the OAuth server in <typeparamref name="TContext"/>: OpenIddict's EF Core stores (applications,
    /// authorizations, scopes and tokens), and the AuthEndpoints stores for pending consent requests and developer apps.
    /// </summary>
    /// <remarks>
    /// Call <c>modelBuilder.UseAuthEndpointsOpenIddict&lt;TUser&gt;()</c> (or <c>&lt;TUser, TKey&gt;</c>) in
    /// <typeparamref name="TContext"/>'s <c>OnModelCreating</c>, with the same <c>TUser</c> as <c>AddOAuthServer</c>,
    /// then add a migration. The stores are closed over the key type the builder was created with, so after
    /// <c>AddOAuthServer&lt;TUser, TKey&gt;()</c> this works with Native AOT.
    /// Events raised while <typeparamref name="TContext"/> has a transaction open wait for its commit.
    /// </remarks>
    public static OAuthServerBuilder AddEntityFrameworkStores<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors | DynamicallyAccessedMemberTypes.NonPublicConstructors | DynamicallyAccessedMemberTypes.PublicProperties)] TContext>(this OAuthServerBuilder builder)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddStores(new EntityFrameworkStores<TContext>());
    }

    // The members EF Core needs on a context type (ConfigureDbContext).
    private sealed class EntityFrameworkStores<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors | DynamicallyAccessedMemberTypes.NonPublicConstructors | DynamicallyAccessedMemberTypes.PublicProperties)] TContext> : OAuthServerStores
        where TContext : DbContext
    {
        public override void Register<TUser, TKey>(OAuthServerBuilder builder)
        {
            var services = builder.Services;
            if (services.Any(service => service.ServiceType == typeof(EntityFrameworkStoresMarker)))
            {
                throw new InvalidOperationException("AddEntityFrameworkStores<TContext>() was already called on this OAuth server.");
            }

            services.AddSingleton<EntityFrameworkStoresMarker>();
            services.TryAddSingleton<OAuthEventTransactions>();
            services.ConfigureDbContext<TContext>((provider, db) => db.AddInterceptors(provider.GetRequiredService<OAuthEventTransactions>()));
            services.TryAddScoped<IOAuthRequestStore<TKey>, EntityFrameworkOAuthRequestStore<TContext, TKey>>();
            services.TryAddScoped<IOAuthDeveloperAppStore<TKey>, EntityFrameworkOAuthDeveloperAppStore<TContext, TKey>>();
            services.TryAddScoped<IOAuthServerQueries, EntityFrameworkOAuthServerQueries<TContext>>();
            services.TryAddScoped<IOAuthServerEventTransactions, EntityFrameworkOAuthServerEventTransactions<TContext>>();
            services.TryAddScoped<IOAuthAuthorizationRefresher, EntityFrameworkOAuthAuthorizationRefresher<TContext>>();
            builder.OpenIddict.AddCore(options => options.UseEntityFrameworkCore().UseDbContext<TContext>());
        }
    }

    private sealed class EntityFrameworkStoresMarker;
}
