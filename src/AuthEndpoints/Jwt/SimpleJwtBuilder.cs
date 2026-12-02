using System.Diagnostics.CodeAnalysis;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthEndpoints.Jwt;

public class SimpleJwtBuilder
{
    public Type UserKeyType { get; }

    public Type UserType { get; }

    public IServiceCollection Services { get; }

    public SimpleJwtOptions Options { get; }

    public SimpleJwtBuilder(Type keyType, Type userType, IServiceCollection services, SimpleJwtOptions options)
    {
        UserKeyType = keyType;
        UserType = userType;
        Services = services;
        Options = options;
    }

    protected SimpleJwtBuilder AddScoped(Type serviceType, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] Type concreteType)
    {
        Services.AddScoped(serviceType, concreteType);
        return this;
    }

    public virtual SimpleJwtBuilder AddAccessTokenGenerator<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TGenerator>() where TGenerator : class
    {
        return AddScoped(typeof(IAccessTokenGenerator), typeof(TGenerator));
    }

    public virtual SimpleJwtBuilder AddRefreshTokenService<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TService>() where TService : class
    {
        return AddScoped(typeof(IRefreshTokenService), typeof(TService));
    }

    public virtual SimpleJwtBuilder AddErrorDescriber<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TDescriber>() where TDescriber : IdentityErrorDescriber
    {
        Services.AddScoped<IdentityErrorDescriber, TDescriber>();
        return this;
    }
}
