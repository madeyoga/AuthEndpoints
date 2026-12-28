using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Runtime.CompilerServices;
using AuthEndpoints.Internal;
using AuthEndpoints.Jwt;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using OpenIddict.EntityFrameworkCore.Models;

namespace AuthEndpoints.OpenIddict;

public static class OAuthServerModelBuilderExtensions
{
    // The members EF Core needs on an entity type: TUser is the principal of the user foreign keys (HasOne<TUser>).
    private const DynamicallyAccessedMemberTypes EntityMembers =
        DynamicallyAccessedMemberTypes.PublicConstructors | DynamicallyAccessedMemberTypes.NonPublicConstructors
        | DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.NonPublicFields
        | DynamicallyAccessedMemberTypes.PublicProperties | DynamicallyAccessedMemberTypes.NonPublicProperties
        | DynamicallyAccessedMemberTypes.Interfaces;

    /// <summary>
    /// Adds the OpenIddict entities, the <c>OAuthRequests</c> pending-consent table, and the <c>OAuthDeveloperApps</c>
    /// table, keyed by <typeparamref name="TUser"/>'s key type, with cascading foreign keys to <typeparamref name="TUser"/>.
    /// Call it from <c>OnModelCreating</c> after <c>base.OnModelCreating</c>, then add a migration.
    /// </summary>
    /// <remarks>
    /// This overload finds the key type at runtime, which Native AOT does not support. Apps published with Native AOT
    /// call <see cref="UseAuthEndpointsOpenIddict{TUser, TKey}"/>.
    /// </remarks>
    /// <typeparam name="TUser">The Identity user type. It must derive from <c>IdentityUser&lt;TKey&gt;</c>.</typeparam>
    /// <param name="builder">The model builder.</param>
    /// <param name="userForeignKey">
    /// <see langword="false"/> when the users table is not in this context, for example when Identity uses a separate DbContext.
    /// </param>
    public static ModelBuilder UseAuthEndpointsOpenIddict<[DynamicallyAccessedMembers(EntityMembers)] TUser>(this ModelBuilder builder, bool userForeignKey = true)
        where TUser : class
    {
        ArgumentNullException.ThrowIfNull(builder);
        // Fails here when TUser is not an IdentityUser<TKey>.
        var keyType = TypeHelper.FindKeyType(typeof(TUser));
        if (!RuntimeFeature.IsDynamicCodeSupported)
        {
            throw new InvalidOperationException(
                $"UseAuthEndpointsOpenIddict<{Display(typeof(TUser))}>() finds the user key type at runtime, which needs dynamic code (Native AOT does not have it). " +
                $"Call UseAuthEndpointsOpenIddict<{Display(typeof(TUser))}, {Display(keyType)}>() instead.");
        }

        typeof(OAuthServerModelBuilderExtensions)
            .GetMethod(nameof(Apply), BindingFlags.NonPublic | BindingFlags.Static)!
            .MakeGenericMethod(typeof(TUser), keyType)
            .Invoke(null, BindingFlags.DoNotWrapExceptions, binder: null, [builder, userForeignKey], culture: null);
        return builder;
    }

    /// <summary>
    /// Same as <see cref="UseAuthEndpointsOpenIddict{TUser}"/>, with the user's key type given at compile time, so it
    /// works in apps published with Native AOT. Use the same <typeparamref name="TKey"/> as <c>AddOAuthServer</c>.
    /// </summary>
    /// <typeparam name="TUser">The Identity user type.</typeparam>
    /// <typeparam name="TKey">The key type of <typeparamref name="TUser"/>, and of the consent and developer app tables.</typeparam>
    /// <param name="builder">The model builder.</param>
    /// <param name="userForeignKey">
    /// <see langword="false"/> when the users table is not in this context, for example when Identity uses a separate DbContext.
    /// </param>
    public static ModelBuilder UseAuthEndpointsOpenIddict<[DynamicallyAccessedMembers(EntityMembers)] TUser, TKey>(this ModelBuilder builder, bool userForeignKey = true)
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey>
    {
        ArgumentNullException.ThrowIfNull(builder);
        Apply<TUser, TKey>(builder, userForeignKey);
        return builder;
    }

    // IdentityRole<Guid> rather than IdentityRole`1, for error messages.
    private static string Display(Type type) => type.IsGenericType
        ? $"{type.Name[..type.Name.IndexOf('`')]}<{string.Join(", ", type.GenericTypeArguments.Select(Display))}>"
        : type.Name;

    private static void Apply<[DynamicallyAccessedMembers(EntityMembers)] TUser, TKey>(ModelBuilder builder, bool userForeignKey)
        where TUser : class
        where TKey : IEquatable<TKey>
    {
        builder.UseOpenIddict();
        builder.Entity<OpenIddictEntityFrameworkCoreToken>()
            .Property(token => token.ReferenceId)
            .HasMaxLength(OAuthServerConstants.ReferenceTokenLength);
        builder.Entity<OpenIddictEntityFrameworkCoreApplication>()
            .Property(application => application.ClientId)
            .HasMaxLength(OAuthStoreLimits.ClientIdLength);
        Configure(builder.Entity<OAuthRequest<TKey>>());
        Configure(builder.Entity<OAuthDeveloperApp<TKey>>());
        if (userForeignKey)
        {
            builder.Entity<OAuthRequest<TKey>>()
                .HasOne<TUser>()
                .WithMany()
                .HasForeignKey(row => row.UserId)
                .OnDelete(DeleteBehavior.Cascade);

            // Deleting the owner removes the row. The OpenIddict application is then refused at once
            // and deleted by the next cleanup pass.
            builder.Entity<OAuthDeveloperApp<TKey>>()
                .HasOne<TUser>()
                .WithMany()
                .HasForeignKey(row => row.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        }
    }

    private static void Configure<TKey>(EntityTypeBuilder<OAuthDeveloperApp<TKey>> builder)
        where TKey : IEquatable<TKey>
    {
        builder.ToTable(OAuthServerConstants.DeveloperAppTable);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.ClientId).HasMaxLength(64);
        builder.Property(row => row.Name).HasMaxLength(OAuthStoreLimits.DeveloperAppNameLength);
        builder.Property(row => row.HomepageUrl).HasMaxLength(2048);
        builder.Property(row => row.Description).HasMaxLength(OAuthStoreLimits.DeveloperAppDescriptionLength);
        builder.Property(row => row.Status).HasConversion<string>().HasMaxLength(32);
        builder.HasIndex(row => row.ClientId).IsUnique();
        builder.HasIndex(row => row.OwnerId);
    }

    private static void Configure<TKey>(EntityTypeBuilder<OAuthRequest<TKey>> builder)
        where TKey : IEquatable<TKey>
    {
        builder.ToTable(OAuthServerConstants.RequestTable);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.ClientId).HasMaxLength(OAuthStoreLimits.ClientIdLength);
        builder.Property(row => row.ClientName).HasMaxLength(200);
        builder.Property(row => row.RedirectUri).HasMaxLength(2048);
        builder.Property(row => row.RedirectHost).HasMaxLength(255);
        builder.Property(row => row.CodeChallenge).HasMaxLength(128);
        builder.Property(row => row.Scope).HasMaxLength(256);
        builder.Property(row => row.State).HasMaxLength(2048);
        builder.Property(row => row.Resource).HasMaxLength(2048);
        builder.Property(row => row.Nonce).HasMaxLength(OAuthStoreLimits.NonceLength);
        builder.Property(row => row.AuthenticationMethods).HasMaxLength(OAuthStoreLimits.AuthenticationMethodsLength);
        builder.HasIndex(row => row.UserId);
        builder.HasIndex(row => row.ExpiresAt);
    }
}
