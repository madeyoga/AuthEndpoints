using System.Runtime.CompilerServices;
using AuthEndpoints.Internal;
using AuthEndpoints.Jwt;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AuthEndpoints.OpenIddict;

/// <summary>
/// The user's key type, carried on <see cref="OAuthServerBuilder"/>. <c>AddOAuthServer&lt;TUser, TKey&gt;</c> creates it
/// at compile time; <c>AddOAuthServer&lt;TUser&gt;</c> finds the key type at runtime, where dynamic code is supported.
/// Every service and store closed over the key type is registered through it, so both paths share the same code.
/// </summary>
internal abstract class OAuthServerUserKey
{
    /// <summary>Registers the services that are generic over the key type.</summary>
    public abstract void AddServices(IServiceCollection services);

    /// <summary>Calls <see cref="OAuthServerStores.Register{TUser, TKey}"/> with the builder's types.</summary>
    public abstract void AddStores(OAuthServerStores stores, OAuthServerBuilder builder);

    /// <summary>Finds <typeparamref name="TUser"/>'s key type at runtime, for the <c>&lt;TUser&gt;</c>-only methods.</summary>
    /// <param name="overload">The method the caller used, for the error message, for example <c>AddOAuthServer</c>.</param>
    public static OAuthServerUserKey Find<TUser>(string overload)
        where TUser : class
    {
        // Fails here, at registration, when TUser is not an IdentityUser<TKey>.
        var keyType = TypeHelper.FindKeyType(typeof(TUser));
        if (!RuntimeFeature.IsDynamicCodeSupported)
        {
            throw new InvalidOperationException(
                $"{overload}<{Display(typeof(TUser))}>() finds the user key type at runtime, which needs dynamic code (Native AOT does not have it). " +
                $"Call {overload}<{Display(typeof(TUser))}, {Display(keyType)}>() instead.");
        }

        return (OAuthServerUserKey)Activator.CreateInstance(
            typeof(OAuthServerUserKey<,>).MakeGenericType(typeof(TUser), keyType))!;
    }

    // IdentityRole<Guid> rather than IdentityRole`1, for error messages.
    internal static string Display(Type type) => type.IsGenericType
        ? $"{type.Name[..type.Name.IndexOf('`')]}<{string.Join(", ", type.GenericTypeArguments.Select(Display))}>"
        : type.Name;
}

internal sealed class OAuthServerUserKey<TUser, TKey> : OAuthServerUserKey
    where TUser : IdentityUser<TKey>
    where TKey : IEquatable<TKey>
{
    public override void AddServices(IServiceCollection services)
    {
        services.TryAddScoped<IOAuthConsentService, OAuthConsentService<TKey>>();
        services.TryAddScoped<IOAuthConnectedAppService, OAuthConnectedAppService<TKey>>();
        services.TryAddScoped<OAuthDeveloperAppService<TKey>>();
        services.TryAddScoped<IOAuthDeveloperAppService>(provider => provider.GetRequiredService<OAuthDeveloperAppService<TKey>>());
        services.TryAddScoped<IOAuthDeveloperAppGate>(provider => provider.GetRequiredService<OAuthDeveloperAppService<TKey>>());
        services.TryAddSingleton<IOAuthServerCleanup, OAuthServerCleanup<TKey>>();
        services.TryAddSingleton<OAuthServerMarker, OAuthServerMarker<TKey>>();
    }

    public override void AddStores(OAuthServerStores stores, OAuthServerBuilder builder)
        => stores.Register<TUser, TKey>(builder);
}
