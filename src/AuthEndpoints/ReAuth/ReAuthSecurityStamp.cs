using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthEndpoints.ReAuth;

internal interface IReAuthSecurityStamp
{
    bool SupportsUserSecurityStamp { get; }

    /// <summary>The signed-in user's current stamp and lockout, read with one user lookup. Null when the user is gone.</summary>
    Task<ReAuthUserState?> GetStateAsync(ClaimsPrincipal signedInUser);
}

/// <param name="Stamp">The current security stamp, or null when the store has none.</param>
/// <param name="LockedOut">The account is locked out now. Lockout does not rotate the stamp, so a proof issued before it is checked here.</param>
internal sealed record ReAuthUserState(string? Stamp, bool LockedOut);

internal sealed class ReAuthSecurityStamp<TUser> : IReAuthSecurityStamp
    where TUser : class
{
    private readonly UserManager<TUser> _users;

    public ReAuthSecurityStamp(UserManager<TUser> users)
    {
        _users = users;
    }

    public bool SupportsUserSecurityStamp => _users.SupportsUserSecurityStamp;

    public async Task<ReAuthUserState?> GetStateAsync(ClaimsPrincipal signedInUser)
    {
        var user = await _users.GetUserAsync(signedInUser);
        if (user is null)
        {
            return null;
        }

        return new ReAuthUserState(
            _users.SupportsUserSecurityStamp ? await _users.GetSecurityStampAsync(user) : null,
            _users.SupportsUserLockout && await _users.IsLockedOutAsync(user));
    }
}

/// <summary>
/// The user type for the ReAuth security stamp check, registered by the generic <c>Add…&lt;TUser&gt;</c> calls that know it.
/// </summary>
internal sealed class ReAuthUserType
{
    private readonly Func<IServiceProvider, IReAuthSecurityStamp> _create;

    private ReAuthUserType(Type userType, Func<IServiceProvider, IReAuthSecurityStamp> create)
    {
        UserType = userType;
        _create = create;
    }

    public Type UserType { get; }

    public IReAuthSecurityStamp Create(IServiceProvider services) => _create(services);

    /// <summary>Registers <typeparamref name="TUser"/> once. A second user type is reported when ReAuth runs.</summary>
    public static void Add<TUser>(IServiceCollection services)
        where TUser : class
    {
        if (services.Any(descriptor => descriptor.ServiceType == typeof(ReAuthUserType)
                && descriptor.ImplementationInstance is ReAuthUserType existing
                && existing.UserType == typeof(TUser)))
        {
            return;
        }

        services.AddSingleton(new ReAuthUserType(
            typeof(TUser),
            provider => new ReAuthSecurityStamp<TUser>(provider.GetRequiredService<UserManager<TUser>>())));
    }
}

internal static class ReAuthSecurityStampFactory
{
    public static IReAuthSecurityStamp Create(IServiceProvider services, IServiceCollection registrations)
    {
        var registered = services.GetServices<ReAuthUserType>().ToArray();
        if (registered.Length == 1)
        {
            return registered[0].Create(services);
        }

        if (registered.Length > 1)
        {
            throw new InvalidOperationException(
                "ReAuth checks the security stamp of one user type, but AuthEndpoints was registered for " +
                $"{string.Join(" and ", registered.Select(item => item.UserType.Name))}.");
        }

        return FromUserManager(services, registrations);
    }

    // Only the non-generic building blocks (AddReAuthScheme, AddAccountManagementEndpoints, AddPasskeyEndpoints) were
    // called, so the user type is the one UserManager<TUser> the host registered. typeof(ReAuthSecurityStamp<>) is known
    // here, so trimming keeps its constructor, and TUser is a reference type, so Native AOT shares its code.
    private static IReAuthSecurityStamp FromUserManager(IServiceProvider services, IServiceCollection registrations)
    {
        var userTypes = registrations
            .Select(descriptor => descriptor.ServiceType)
            .Where(type => type.IsGenericType && type.GetGenericTypeDefinition() == typeof(UserManager<>))
            .Select(type => type.GenericTypeArguments[0])
            .Distinct()
            .ToArray();

        if (userTypes.Length != 1)
        {
            throw new InvalidOperationException(
                "ReAuth requires exactly one UserManager<TUser> registration to check the security stamp.");
        }

        var stampType = typeof(ReAuthSecurityStamp<>).MakeGenericType(userTypes[0]);
        return (IReAuthSecurityStamp)ActivatorUtilities.CreateInstance(services, stampType);
    }
}
