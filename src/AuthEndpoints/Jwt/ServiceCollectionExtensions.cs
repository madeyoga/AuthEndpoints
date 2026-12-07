using System.Diagnostics.CodeAnalysis;
using System.IdentityModel.Tokens.Jwt;
using AuthEndpoints.Identity;
using AuthEndpoints.SignIn;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthEndpoints.Jwt;

internal sealed class JwtEndpointsModule;

public static class ServiceCollectionExtensions
{
    private static IServiceCollection AddSimpleJwtCore<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor)] TUser>(this IServiceCollection services, SimpleJwtOptions options)
        where TUser : class
    {
        services.AddModule<JwtEndpointsModule>();
        SignInCompleterRegistry.AddJwtCompleter(services);

        _ = TypeHelper.FindGenericBaseType(typeof(TUser), typeof(IdentityUser<>))
            ?? throw TypeHelper.NotIdentityUser(typeof(TUser));

        services.AddSingleton(Options.Create(options));
        services.AddOptions<SimpleJwtOptions>()
            .Configure(o =>
            {
                o.Issuer = options.Issuer;
                o.Audience = options.Audience;
                o.AccessTokenLifetime = options.AccessTokenLifetime;
                o.SigningOptions = options.SigningOptions;
                o.TokenValidationParameters = options.TokenValidationParameters;
                o.RefreshTokenTransport = options.RefreshTokenTransport;
                o.RefreshTokenLifetime = options.RefreshTokenLifetime;
                o.AbsoluteLifetime = options.AbsoluteLifetime;
            })
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<SimpleJwtOptions>, SimpleJwtOptionsValidator>());

        services.TryAddSingleton(TimeProvider.System);

        services.TryAddScoped<IAccessTokenGenerator, AccessTokenGenerator>();
        services.TryAddScoped<IRefreshTokenService, RefreshTokenService>();
        services.TryAddScoped<RefreshTokenCookieWriter>();
        services.TryAddScoped<JwtSecurityTokenHandler>();

        services.AddIdentityEndpointRateLimiting();
        services.AddAccountSecurityNotifier();

        return services;
    }

    /// <summary>Adds the JWT session with default options. The signing key must still be set: prefer the overload with a callback.</summary>
    public static IServiceCollection AddJwtEndpoints<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor)] TUser>(this IServiceCollection services)
        where TUser : class
    {
        return services.AddJwtEndpoints<TUser>(o => { }, o => { });
    }

    /// <summary>
    /// Adds the JWT session: <c>POST /create</c>, refresh, verify and logout, JWT bearer validation, and the refresh-token service.
    /// To change how access tokens are made, register your own <see cref="IAccessTokenGenerator"/> after this call.
    /// </summary>
    public static IServiceCollection AddJwtEndpoints<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor)] TUser>(
        this IServiceCollection services,
        Action<SimpleJwtOptions> setup,
        Action<JwtBearerOptions>? jwtSetup = null)
        where TUser : class
    {
        var sjOptions = new SimpleJwtOptions();
        setup(sjOptions);

        var validationResult = new SimpleJwtOptionsValidator().Validate(nameof(SimpleJwtOptions), sjOptions);
        if (validationResult is { Succeeded: false })
            throw new OptionsValidationException(nameof(SimpleJwtOptions), typeof(SimpleJwtOptions), validationResult.Failures);

        var validationParams = sjOptions.TokenValidationParameters ?? new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = sjOptions.Issuer,
            ValidateAudience = true,
            ValidAudience = sjOptions.Audience,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = sjOptions.SigningOptions.ToSecurityKey()
        };

        services.AddAuthentication()
            .AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, options =>
            {
                options.TokenValidationParameters = validationParams;
                jwtSetup?.Invoke(options);
            });

        return AddSimpleJwtCore<TUser>(services, sjOptions);
    }
}
