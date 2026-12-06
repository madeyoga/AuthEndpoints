using System.Diagnostics.CodeAnalysis;
using System.Threading.RateLimiting;
using AuthEndpoints.Identity;
using AuthEndpoints.Jwt;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation;
using OpenIddict.Validation.AspNetCore;

namespace AuthEndpoints.OpenIddict;

/// <summary>Returned by <c>AddAuthEndpointsOpenIddict</c> for further configuration.</summary>
public sealed class OAuthServerBuilder
{
    private readonly OAuthServerUserKey _userKey;

    internal OAuthServerBuilder(IServiceCollection services, OpenIddictBuilder openIddict, Type userType, OAuthServerUserKey userKey)
    {
        Services = services;
        OpenIddict = openIddict;
        UserType = userType;
        _userKey = userKey;
    }

    public IServiceCollection Services { get; }

    /// <summary>
    /// The Identity user type passed to <c>AddOAuthServer</c>. Store packages get its key type through
    /// <see cref="AddStores"/> instead of reading it from this type.
    /// </summary>
    public Type UserType { get; }

    /// <summary>
    /// Registers the stores the OAuth server reads and writes through. Store packages call this from their own
    /// extension, for example <c>AddEntityFrameworkStores&lt;TContext&gt;()</c>. <paramref name="stores"/> gets the user
    /// and key types the builder was created with.
    /// </summary>
    public OAuthServerBuilder AddStores(OAuthServerStores stores)
    {
        ArgumentNullException.ThrowIfNull(stores);
        _userKey.AddStores(stores, this);
        return this;
    }

    private const string BindingReflection =
        "Binds OAuthServerOptions by reflection. Under trimming or Native AOT, call services.AddOptions<OAuthServerOptions>().BindConfiguration(...) in the app, with the configuration binding source generator.";

    /// <summary>The underlying OpenIddict builder, for settings this package does not cover.</summary>
    public OpenIddictBuilder OpenIddict { get; }

    /// <summary>Binds <see cref="OAuthServerOptions"/> from a configuration section, for example <c>OAuthServer</c>.</summary>
    /// <remarks>
    /// The binding uses reflection. In an app published with Native AOT or trimming, bind in the app instead, where the
    /// configuration binding source generator handles it:
    /// <c>services.AddOptions&lt;OAuthServerOptions&gt;().BindConfiguration("OAuthServer")</c>.
    /// </remarks>
    [RequiresUnreferencedCode(BindingReflection)]
    [RequiresDynamicCode(BindingReflection)]
    public OAuthServerBuilder BindConfiguration(string sectionPath)
    {
        Services.AddOptions<OAuthServerOptions>().BindConfiguration(sectionPath);
        return this;
    }

    /// <summary>Replaces the default <see cref="IOAuthPrincipalFactory"/> (which puts the user id in <c>sub</c>).</summary>
    public OAuthServerBuilder AddPrincipalFactory<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TFactory>()
        where TFactory : class, IOAuthPrincipalFactory
    {
        Services.RemoveAll<IOAuthPrincipalFactory>();
        Services.AddScoped<IOAuthPrincipalFactory, TFactory>();
        return this;
    }

    /// <summary>
    /// Limits <c>/connect/token</c> and <c>/connect/revoke</c> with the host's own limiter instead of the built-in fixed
    /// window, and turns the limit on. <paramref name="create"/> runs once; any <c>System.Threading.RateLimiting</c> limiter
    /// works (sliding window, token bucket, chained), partitioned on what <see cref="OAuthRateLimitContext"/> carries. The host
    /// owns the limiter. A rejected request gets <c>429</c> with <c>temporarily_unavailable</c> and <c>Retry-After</c>.
    /// </summary>
    public OAuthServerBuilder AddTokenRateLimiter(Func<IServiceProvider, PartitionedRateLimiter<OAuthRateLimitContext>> create)
    {
        ArgumentNullException.ThrowIfNull(create);
        Services.RemoveAll<OAuthTokenRateLimiterFactory>();
        Services.AddSingleton(new OAuthTokenRateLimiterFactory(create));
        return this;
    }

    /// <summary>
    /// Adds a subscriber for <see cref="OAuthServerEvent"/>s, for example an audit log. Call it once per subscriber; each
    /// one gets every event, in registration order. Subscribers are scoped. One that throws is logged and skipped.
    /// </summary>
    public OAuthServerBuilder AddServerEvents<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TEvents>()
        where TEvents : class, IOAuthServerEvents
    {
        Services.TryAddEnumerable(ServiceDescriptor.Scoped<IOAuthServerEvents, TEvents>());
        return this;
    }

    /// <summary>
    /// Decides which hosts may serve client ID metadata documents, after <c>ClientMetadataDocuments.DeniedHosts</c> and
    /// <c>AllowedHosts</c>. Without it, every public host those lists allow is accepted.
    /// </summary>
    public OAuthServerBuilder AddClientMetadataHostFilter<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TFilter>()
        where TFilter : class, IOAuthClientMetadataHostFilter
    {
        Services.RemoveAll<IOAuthClientMetadataHostFilter>();
        Services.AddScoped<IOAuthClientMetadataHostFilter, TFilter>();
        return this;
    }

    /// <summary>
    /// Shows who built a developer app on the consent card (<c>owner</c>). Without it, <c>owner</c> is always
    /// <see langword="null"/>: the package never reads the owner's email or user name itself.
    /// </summary>
    public OAuthServerBuilder AddDeveloperAppOwnerDisplay<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TDisplay>()
        where TDisplay : class, IOAuthDeveloperAppOwnerDisplay
    {
        Services.RemoveAll<IOAuthDeveloperAppOwnerDisplay>();
        Services.AddScoped<IOAuthDeveloperAppOwnerDisplay, TDisplay>();
        return this;
    }

    /// <summary>
    /// Replaces the default <see cref="IOAuthScopeDescriptions"/> (which reads <see cref="OAuthServerOptions.ScopeDefinitions"/>),
    /// for example to load scope display names and descriptions from a database or resource files.
    /// </summary>
    public OAuthServerBuilder AddScopeDescriptions<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TDescriptions>()
        where TDescriptions : class, IOAuthScopeDescriptions
    {
        Services.RemoveAll<IOAuthScopeDescriptions>();
        Services.AddScoped<IOAuthScopeDescriptions, TDescriptions>();
        return this;
    }
}

public static class OAuthServerServiceCollectionExtensions
{
    /// <summary>
    /// The default recipe: registers the OAuth 2.0 authorization server (authorization code + PKCE, rotating refresh
    /// tokens, revocation, metadata) with the safe defaults of <see cref="OAuthServerOptions"/>, local token validation,
    /// and the services the consent API and developer app API need (authorization and antiforgery).
    /// Set what only the host can decide: <see cref="OAuthServerOptions.Issuer"/>, <see cref="OAuthServerOptions.Audience"/>,
    /// <see cref="OAuthServerOptions.Scopes"/>, <see cref="OAuthServerOptions.LoginUrl"/>,
    /// <see cref="OAuthServerOptions.ConsentUrl"/>, and one <see cref="OAuthServerOptions.Certificates"/> source.
    /// Anonymous registration stays off unless <see cref="OAuthDynamicRegistrationOptions.Enabled"/> is set.
    /// Add storage to the returned builder, for example <c>AddEntityFrameworkStores&lt;TContext&gt;()</c> from
    /// AuthEndpoints.OpenIddict.EntityFrameworkCore (then call <c>modelBuilder.UseAuthEndpointsOpenIddict&lt;TUser&gt;()</c>
    /// in the DbContext). Then call <c>app.MapOAuthServer()</c> after <c>UseAuthentication</c>, and, when
    /// <see cref="OAuthServerOptions.Clients"/> is used, <c>SeedOAuthClientsAsync()</c> after migrations.
    /// Use it instead of <see cref="AddAuthEndpointsOpenIddict{TUser}"/>, once per host.
    /// </summary>
    /// <remarks>
    /// This overload finds the key type at runtime, which Native AOT does not support. Apps published with Native AOT
    /// call <see cref="AddOAuthServer{TUser, TKey}"/>.
    /// </remarks>
    /// <typeparam name="TUser">The Identity user type. It must derive from <c>IdentityUser&lt;TKey&gt;</c>.</typeparam>
    /// <returns>The builder, for <c>AddPrincipalFactory</c>, <c>AddDeveloperAppOwnerDisplay</c>, and OpenIddict settings.</returns>
    public static OAuthServerBuilder AddOAuthServer<TUser>(
        this IServiceCollection services,
        Action<OAuthServerOptions>? configure = null)
        where TUser : class
    {
        ArgumentNullException.ThrowIfNull(services);
        EnsureNotRegistered(services);
        return AddOAuthServerCore<TUser>(services, configure, OAuthServerUserKey.Find<TUser>(nameof(AddOAuthServer)));
    }

    /// <summary>
    /// Same as <see cref="AddOAuthServer{TUser}"/>, with the user's key type given at compile time. The services and
    /// stores closed over <typeparamref name="TKey"/> are then registered without <c>MakeGenericType</c>, so this overload
    /// works in apps published with Native AOT. With EF Core storage, call
    /// <c>modelBuilder.UseAuthEndpointsOpenIddict&lt;TUser, TKey&gt;()</c> in the DbContext.
    /// </summary>
    /// <typeparam name="TUser">The Identity user type.</typeparam>
    /// <typeparam name="TKey">The key type of <typeparamref name="TUser"/>, for example <see cref="Guid"/> or <see cref="string"/>.</typeparam>
    /// <returns>The builder, for <c>AddPrincipalFactory</c>, <c>AddDeveloperAppOwnerDisplay</c>, and OpenIddict settings.</returns>
    public static OAuthServerBuilder AddOAuthServer<TUser, TKey>(
        this IServiceCollection services,
        Action<OAuthServerOptions>? configure = null)
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey>
    {
        ArgumentNullException.ThrowIfNull(services);
        EnsureNotRegistered(services);
        return AddOAuthServerCore<TUser>(services, configure, new OAuthServerUserKey<TUser, TKey>());
    }

    private static void EnsureNotRegistered(IServiceCollection services)
    {
        if (services.Any(descriptor => descriptor.ServiceType == typeof(OAuthServerMarker)))
        {
            throw new InvalidOperationException(
                "The OAuth server is already registered. Call AddOAuthServer<TUser>() once, and not together with AddAuthEndpointsOpenIddict<TUser>().");
        }
    }

    private static OAuthServerBuilder AddOAuthServerCore<TUser>(
        IServiceCollection services,
        Action<OAuthServerOptions>? configure,
        OAuthServerUserKey userKey)
        where TUser : class
    {
        // The consent and developer app routes require a signed-in user and a CSRF token for cookie callers.
        services.AddAuthorization();
        services.AddAntiforgery();
        return AddOpenIddictCore<TUser>(services, configure, userKey);
    }

    /// <summary>
    /// Adds an OpenIddict authorization server and local token validation. Add storage to the returned builder.
    /// Authorization code + PKCE (S256 only), rotating refresh tokens, reference tokens, and a host consent page.
    /// With EF Core storage, call <c>modelBuilder.UseAuthEndpointsOpenIddict&lt;TUser&gt;()</c> in the DbContext. Call
    /// <c>app.MapAuthEndpointsOpenIddict()</c> after <c>UseAuthentication</c>.
    /// </summary>
    /// <remarks>
    /// This overload finds the key type at runtime, which Native AOT does not support. Apps published with Native AOT
    /// call <see cref="AddAuthEndpointsOpenIddict{TUser, TKey}"/>.
    /// </remarks>
    /// <typeparam name="TUser">
    /// The Identity user type. It must derive from <c>IdentityUser&lt;TKey&gt;</c>; the key type of the consent table comes from it.
    /// Also used to re-check the user on every code exchange and refresh.
    /// </typeparam>
    public static OAuthServerBuilder AddAuthEndpointsOpenIddict<TUser>(
        this IServiceCollection services,
        Action<OAuthServerOptions>? configure = null)
        where TUser : class
    {
        ArgumentNullException.ThrowIfNull(services);
        return AddOpenIddictCore<TUser>(services, configure, OAuthServerUserKey.Find<TUser>(nameof(AddAuthEndpointsOpenIddict)));
    }

    /// <summary>
    /// Same as <see cref="AddAuthEndpointsOpenIddict{TUser}"/>, with the user's key type given at compile time, so it works
    /// in apps published with Native AOT.
    /// </summary>
    /// <typeparam name="TUser">The Identity user type. Used to re-check the user on every code exchange and refresh.</typeparam>
    /// <typeparam name="TKey">The key type of <typeparamref name="TUser"/>, and of the consent and developer app tables.</typeparam>
    public static OAuthServerBuilder AddAuthEndpointsOpenIddict<TUser, TKey>(
        this IServiceCollection services,
        Action<OAuthServerOptions>? configure = null)
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey>
    {
        ArgumentNullException.ThrowIfNull(services);
        return AddOpenIddictCore<TUser>(services, configure, new OAuthServerUserKey<TUser, TKey>());
    }

    private static OAuthServerBuilder AddOpenIddictCore<TUser>(
        IServiceCollection services,
        Action<OAuthServerOptions>? configure,
        OAuthServerUserKey userKey)
        where TUser : class
    {
        var optionsBuilder = services.AddOptions<OAuthServerOptions>();
        if (configure is not null)
        {
            optionsBuilder.Configure(configure);
        }

        optionsBuilder.ValidateOnStart();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<OAuthServerOptions>, OAuthServerOptionsValidator>());
        services.TryAddSingleton(TimeProvider.System);
        services.AddHttpContextAccessor();
        // Source-generated JSON for the routes' bodies, for Native AOT.
        services.AddOAuthServerJson();
        services.TryAddScoped<IOAuthPrincipalFactory, UserIdOAuthPrincipalFactory>();
        services.TryAddScoped<IOAuthUserValidator, IdentityOAuthUserValidator<TUser>>();
        services.TryAddScoped<IOAuthSessionStampCheck, IdentityOAuthSessionStampCheck<TUser>>();
        services.TryAddScoped<IOAuthUserProfiles, IdentityOAuthUserProfiles<TUser>>();
        services.TryAddScoped<IOAuthUserRoles, IdentityOAuthUserRoles<TUser>>();
        services.TryAddScoped<IOAuthScopeDescriptions, OptionsOAuthScopeDescriptions>();
        // OpenID Connect amr: tell the sign-in cookie which method signed the user in. Inert without the openid scope.
        OAuthSignInMethodRegistration<TUser>.Register(services);
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<CookieAuthenticationOptions>, OAuthSignInMethodCookieEvents>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<SecurityStampValidatorOptions>, OAuthSignInMethodCookieEvents>());
        // A refused token caller gets 401 or 403 from the sign-in cookie, not a redirect. On unless BearerRequestsSkipCookieRedirects is off.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<CookieAuthenticationOptions>, OAuthBearerCookieRedirects>());
        services.TryAddSingleton<IOAuthDeveloperAppOwnerDisplay, NoOAuthDeveloperAppOwnerDisplay>();
        // Audit events. Without an IOAuthServerEvents subscriber, nothing is raised.
        services.TryAddScoped<OAuthServerEventDispatcher>();
        // Stores come from a store package, for example AddEntityFrameworkStores<TContext>() from
        // AuthEndpoints.OpenIddict.EntityFrameworkCore. The services below read and write only through them.
        // Consent, connected apps, developer apps, cleanup, and the map-time marker, closed over the user key type.
        userKey.AddServices(services);
        services.TryAddSingleton<OAuthRegistrationRateLimiter>();
        // Token and revocation endpoint limit. Inert unless TokenRateLimit.Enabled or AddTokenRateLimiter.
        services.TryAddSingleton<OAuthTokenRateLimiter>();
        // Client ID metadata documents. Inert until ClientMetadataDocuments.Enabled is set.
        services.TryAddSingleton<IOAuthClientMetadataHostFilter, AllowAllClientMetadataHosts>();
        services.TryAddSingleton<IOAuthClientMetadataDnsResolver, SystemClientMetadataDnsResolver>();
        services.TryAddSingleton<OAuthClientMetadataFetcher>();
        services.TryAddSingleton<OAuthClientMetadataRateLimiter>();
        services.TryAddScoped<OAuthClientMetadataResolver>();
        services.AddHttpClient(OAuthClientMetadataFetcher.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(provider => OAuthClientMetadataFetcher.CreateHandler(
                provider.GetRequiredService<IOptions<OAuthServerOptions>>().Value.ClientMetadataDocuments))
            // The default HttpClient logging writes request URLs. Keep fetches out of the logs.
            .RemoveAllLoggers();
        services.AddHostedService<OAuthServerCleanupService>();
        // An OAuth access token arrives in Authorization: Bearer, so RequireAntiforgery() lets it skip the CSRF check
        // like Identity bearer and JWT. Routes a token must never call use RequireAntiforgery(allowBearer: false).
        services.Configure<AuthEndpointsAntiforgeryOptions>(antiforgery =>
        {
            if (!antiforgery.BearerSchemes.Contains(OAuthServerConstants.AccessTokenScheme))
            {
                antiforgery.BearerSchemes.Add(OAuthServerConstants.AccessTokenScheme);
            }
        });

        // OpenIddict's own stores (applications, authorizations, scopes, tokens) come from the store package too.
        var openIddict = services.AddOpenIddict()
            .AddCore(_ => { })
            .AddServer(options =>
            {
                options.SetAuthorizationEndpointUris(OAuthServerConstants.AuthorizationEndpointPath.TrimStart('/'))
                    .SetTokenEndpointUris(OAuthServerConstants.TokenEndpointPath.TrimStart('/'))
                    .SetRevocationEndpointUris(OAuthServerConstants.RevocationEndpointPath.TrimStart('/'))
                    .SetConfigurationEndpointUris(OAuthServerConstants.AuthorizationServerMetadataPath.TrimStart('/'))
                    .AllowAuthorizationCodeFlow()
                    .AllowRefreshTokenFlow()
                    .RequireProofKeyForCodeExchange()
                    .SetRefreshTokenReuseLeeway(TimeSpan.Zero)
                    .UseReferenceAccessTokens()
                    .UseReferenceRefreshTokens();
                options.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough();
                options.AddEventHandler<OpenIddictServerEvents.ApplyAuthorizationResponseContext>(builder =>
                {
                    builder.UseSingletonHandler<SkipDetachedAuthorizationResponse>();
                    builder.SetOrder(1_000_000);
                });
                options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(builder =>
                {
                    builder.UseScopedHandler<RevalidateGrantUser>();
                    // Before any token is generated for the code or refresh grant.
                    builder.SetOrder(OpenIddictServerHandlers.ValidateSignInDemand.Descriptor.Order + 500);
                });
                // RFC 8252 §7.3: any port on loopback IP redirect URIs. Takes the built-in check's place.
                options.RemoveEventHandler(OpenIddictServerHandlers.Authentication.ValidateClientRedirectUri.Descriptor);
                options.AddEventHandler<OpenIddictServerEvents.ValidateAuthorizationRequestContext>(builder =>
                {
                    builder.AddFilter<OpenIddictServerHandlerFilters.RequireDegradedModeDisabled>();
                    builder.UseScopedHandler<ValidateClientRedirectUriWithLoopbackPorts>();
                    builder.SetOrder(OpenIddictServerHandlers.Authentication.ValidateClientRedirectUri.Descriptor.Order);
                });
                options.AddEventHandler<OpenIddictServerEvents.ProcessAuthenticationContext>(builder =>
                {
                    builder.UseScopedHandler<ResolveClientMetadataDocument>();
                    // Store or refresh a metadata document client just before OpenIddict looks the client up.
                    builder.SetOrder(OpenIddictServerHandlers.ValidateClientId.Descriptor.Order - 1);
                });
                options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(builder =>
                {
                    builder.UseScopedHandler<RequireActiveDeveloperApp>();
                    builder.SetOrder(OpenIddictServerHandlers.ValidateSignInDemand.Descriptor.Order + 400);
                });
                options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(builder =>
                {
                    builder.UseScopedHandler<AttachAccessTokenUserClaims>();
                    // After OpenIddict copies the grant's claims into the access token principal, before it generates the token.
                    builder.SetOrder(OpenIddictServerHandlers.PrepareAccessTokenPrincipal.Descriptor.Order + 500);
                });
                // Before client authentication and any token lookup, so a flood costs no database work.
                options.AddEventHandler<OpenIddictServerEvents.ValidateTokenRequestContext>(builder =>
                {
                    builder.UseSingletonHandler<LimitTokenEndpointRequests>();
                    builder.SetOrder(int.MinValue + 100_000);
                });
                options.AddEventHandler<OpenIddictServerEvents.ValidateRevocationRequestContext>(builder =>
                {
                    builder.UseSingletonHandler<LimitTokenEndpointRequests>();
                    builder.SetOrder(int.MinValue + 100_000);
                });
                // After OpenIddict picks the status code, before it writes the JSON error.
                options.AddEventHandler<OpenIddictServerEvents.ApplyTokenResponseContext>(builder =>
                {
                    builder.UseSingletonHandler<AttachRateLimitResponse<OpenIddictServerEvents.ApplyTokenResponseContext>>();
                    builder.SetOrder(OpenIddictServerAspNetCoreHandlers.AttachHttpResponseCode<OpenIddictServerEvents.ApplyTokenResponseContext>.Descriptor.Order + 1);
                });
                options.AddEventHandler<OpenIddictServerEvents.ApplyRevocationResponseContext>(builder =>
                {
                    builder.UseSingletonHandler<AttachRateLimitResponse<OpenIddictServerEvents.ApplyRevocationResponseContext>>();
                    builder.SetOrder(OpenIddictServerAspNetCoreHandlers.AttachHttpResponseCode<OpenIddictServerEvents.ApplyRevocationResponseContext>.Descriptor.Order + 1);
                });
                options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(builder =>
                {
                    builder.UseScopedHandler<RaiseTokenEvents>();
                    // After the tokens are generated and stored, and their values attached to the response.
                    builder.SetOrder(OpenIddictServerHandlers.AttachSignInParameters.Descriptor.Order + 1_000);
                });
                options.AddEventHandler<OpenIddictServerEvents.HandleConfigurationRequestContext>(builder =>
                {
                    builder.UseSingletonHandler<AttachRegistrationMetadata>();
                    // After every built-in Attach* handler, so the endpoint URLs are final.
                    builder.SetOrder(OpenIddictServerHandlers.Discovery.AttachAdditionalMetadata.Descriptor.Order + 1_000);
                });
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                // Only Authorization: Bearer by default. A token in the URL or a form ends up in logs, proxies,
                // and browser history; QueryStringTokenPaths opts chosen prefixes (SignalR hubs) back in.
                options.UseAspNetCore()
                    .DisableAccessTokenExtractionFromQueryString()
                    .DisableAccessTokenExtractionFromBodyForm();
                options.AddEventHandler(ExtractAccessTokenFromAllowedQueryPaths.Descriptor);
                // ae:caller = delegated and act = {"client_id": …} on every validated access token.
                options.AddEventHandler(AttachDelegatedCallerClaims.Descriptor);
                options.EnableAuthorizationEntryValidation();
            });

        services.AddOptions<OpenIddictServerOptions>()
            .Configure<IOptions<OAuthServerOptions>, IServiceProvider>((server, oauth, provider) =>
            {
                var settings = oauth.Value;
                var clock = provider.GetRequiredService<TimeProvider>();
                server.Issuer = settings.Issuer;
                server.TimeProvider = clock;
                server.AuthorizationCodeLifetime = settings.AuthorizationCodeLifetime;
                server.AccessTokenLifetime = settings.AccessTokenLifetime;
                server.RefreshTokenLifetime = settings.RefreshTokenLifetime;
                server.RefreshTokenReuseLeeway = TimeSpan.Zero;
                server.DisableResourceValidation = settings.DisableResourceValidation;
                server.IgnoreResourcePermissions = settings.IgnoreResourcePermissions;
                // OpenID Connect is opt-in: without the openid scope, openid is neither accepted nor advertised.
                server.Scopes.Remove(OpenIddictConstants.Scopes.OpenId);
                if (settings.OpenIdConnectEnabled)
                {
                    server.UserInfoEndpointUris.Add(Relative(OAuthServerConstants.UserInfoEndpointPath));
                    server.EndSessionEndpointUris.Add(Relative(OAuthServerConstants.EndSessionEndpointPath));
                    server.ConfigurationEndpointUris.Add(Relative(OAuthServerConstants.OpenIdConfigurationPath));
                    server.Claims.Add(OpenIddictConstants.Claims.AuthenticationMethodReference);
                    server.Claims.Add(OpenIddictConstants.Claims.Email);
                    server.Claims.Add(OAuthIdentityClaims.EmailVerified);
                }

                foreach (var scope in settings.AllScopes())
                {
                    server.Scopes.Add(scope);
                }

                foreach (var resource in settings.AllResources())
                {
                    if (Uri.TryCreate(resource, UriKind.Absolute, out var uri))
                    {
                        server.Resources.Add(uri);
                    }
                }

                OAuthServerCertificates.Apply(server, settings.Certificates, clock);
            })
            .PostConfigure(server =>
            {
                server.CodeChallengeMethods.Remove(OpenIddictConstants.CodeChallengeMethods.Plain);
                server.CodeChallengeMethods.Add(OpenIddictConstants.CodeChallengeMethods.Sha256);
                server.TokenValidationParameters.ClockSkew = TimeSpan.Zero;
            });
        services.AddOptions<OpenIddictServerAspNetCoreOptions>()
            .Configure<IOptions<OAuthServerOptions>>((aspNetCore, oauth) =>
            {
                aspNetCore.DisableTransportSecurityRequirement = oauth.Value.DisableTransportSecurityRequirement;
                if (oauth.Value.OpenIdConnectEnabled)
                {
                    aspNetCore.EnableUserInfoEndpointPassthrough = true;
                    aspNetCore.EnableEndSessionEndpointPassthrough = true;
                }
            });
        services.AddOptions<OpenIddictValidationOptions>()
            .Configure<IOptions<OAuthServerOptions>, IServiceProvider>((validation, oauth, provider) =>
            {
                validation.TimeProvider = provider.GetRequiredService<TimeProvider>();
                foreach (var audience in oauth.Value.ValidationAudiences())
                {
                    if (!string.IsNullOrEmpty(audience))
                    {
                        validation.Audiences.Add(audience);
                    }
                }
            })
            .PostConfigure(validation => validation.TokenValidationParameters.ClockSkew = TimeSpan.Zero);

        return new OAuthServerBuilder(services, openIddict, typeof(TUser), userKey);
    }

    private static Uri Relative(string path) => new(path.TrimStart('/'), UriKind.Relative);

    /// <summary>Use <see cref="OAuthServerConstants.AccessTokenScheme"/>.</summary>
    [Obsolete("Use OAuthServerConstants.AccessTokenScheme.")]
    public const string ValidationScheme = OAuthServerConstants.AccessTokenScheme;
}
