using Microsoft.AspNetCore.Identity;

namespace AuthEndpoints.Passkey;

/// <summary>
/// EF stores report passkey support while <see cref="StoreOptions.SchemaVersion"/> is still below
/// <see cref="IdentitySchemaVersions.Version3"/>, then <see cref="UserManager{TUser}.GetPasskeysAsync"/> throws
/// because the model has no passkey table. Callers that only need to know about passkeys treat that as zero passkeys,
/// so a host that has not opted into passkeys keeps working.
/// </summary>
internal static class PasskeyStoreSupport
{
    public static bool IsAvailable<TUser>(UserManager<TUser> userManager) where TUser : class =>
        IsAvailable(userManager, userManager.Options);

    public static bool IsAvailable<TUser>(UserManager<TUser> userManager, IdentityOptions? identityOptions) where TUser : class
    {
        if (!userManager.SupportsUserPasskey)
        {
            return false;
        }

        var schema = identityOptions?.Stores.SchemaVersion;
        return schema is not null && schema >= IdentitySchemaVersions.Version3;
    }

    public static async Task<IList<UserPasskeyInfo>> GetPasskeysAsync<TUser>(UserManager<TUser> userManager, TUser user) where TUser : class =>
        IsAvailable(userManager) ? await userManager.GetPasskeysAsync(user) : [];

    public static async Task<int> CountAsync<TUser>(UserManager<TUser> userManager, TUser user) where TUser : class =>
        (await GetPasskeysAsync(userManager, user)).Count;
}
