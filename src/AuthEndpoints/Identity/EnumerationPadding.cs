using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;

namespace AuthEndpoints.Identity;

/// <summary>
/// Work the unknown-account branch of an enumeration-sensitive route runs so it
/// costs about as much as the branch that has an account. Always on. There is no option to skip it.
/// </summary>
internal static class EnumerationPadding
{
    private const string Purpose = "AuthEndpoints.EnumerationPadding.v1";

    public static string Protect(IDataProtectionProvider provider, string material)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentException.ThrowIfNullOrEmpty(material);
        var protector = provider.CreateProtector(Purpose);
        return Convert.ToBase64String(protector.Protect(Encoding.UTF8.GetBytes(material)));
    }

    public static Task<string> CreateDecoyPasswordResetTokenAsync<TUser>(
        UserManager<TUser> userManager,
        IUserStore<TUser> store,
        IDataProtectionProvider dataProtection,
        string email)
        where TUser : class, new()
        => CreateDecoyTokenAsync(
            userManager,
            store,
            dataProtection,
            email,
            static (manager, user) => manager.GeneratePasswordResetTokenAsync(user));

    public static Task<string> CreateDecoyEmailConfirmationTokenAsync<TUser>(
        UserManager<TUser> userManager,
        IUserStore<TUser> store,
        IDataProtectionProvider dataProtection,
        string email)
        where TUser : class, new()
        => CreateDecoyTokenAsync(
            userManager,
            store,
            dataProtection,
            email,
            static (manager, user) => manager.GenerateEmailConfirmationTokenAsync(user));

    private static async Task<string> CreateDecoyTokenAsync<TUser>(
        UserManager<TUser> userManager,
        IUserStore<TUser> store,
        IDataProtectionProvider dataProtection,
        string email,
        Func<UserManager<TUser>, TUser, Task<string>> generate)
        where TUser : class, new()
    {
        ArgumentNullException.ThrowIfNull(userManager);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(generate);
        ArgumentException.ThrowIfNullOrEmpty(email);

        var user = new TUser();
        try
        {
            if (!TryAssignEphemeralId(user))
            {
                return Protect(dataProtection, email);
            }

            if (store is IUserSecurityStampStore<TUser> stamps)
            {
                await stamps.SetSecurityStampAsync(user, Guid.NewGuid().ToString("N"), CancellationToken.None);
            }

            if (store is IUserEmailStore<TUser> emails)
            {
                await emails.SetEmailAsync(user, email, CancellationToken.None);
            }

            return await generate(userManager, user);
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or FormatException or ArgumentException)
        {
            return Protect(dataProtection, email);
        }
    }

    // IdentityUser<TKey>.Id is set directly, without reflection (trimming, Native AOT). Other key types cannot be given
    // an id that is unique without a database, so they use the protected fallback.
    private static bool TryAssignEphemeralId<TUser>(TUser user)
        where TUser : class
    {
        switch (user)
        {
            case IdentityUser<string> stringKeyed:
                stringKeyed.Id = Guid.NewGuid().ToString("N");
                return true;
            case IdentityUser<Guid> guidKeyed:
                guidKeyed.Id = Guid.NewGuid();
                return true;
            default:
                return false;
        }
    }
}
