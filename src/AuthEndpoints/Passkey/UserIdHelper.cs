using AuthEndpoints.Jwt;
using Microsoft.AspNetCore.Identity;

namespace AuthEndpoints.Passkey;

internal static class UserIdHelper
{
    public static string CreateUserIdString(Type userType, IPasskeyUserIdFactory? factory = null)
    {
        var keyType = TypeHelper.FindKeyType(userType);

        if (keyType == typeof(string) || keyType == typeof(Guid))
        {
            return factory?.CreateUserId() ?? Guid.NewGuid().ToString();
        }

        throw new NotSupportedException(
            "Passwordless passkey registration requires IdentityUser with a string or Guid key " +
            "so the user id can be chosen before CreateAsync.");
    }

    /// <summary>
    /// Sets the id <see cref="CreateUserIdString"/> chose. Only string and Guid keys get here, so Id is set directly,
    /// without reflection or a TypeConverter (trimming, Native AOT).
    /// </summary>
    public static void SetUserId<TUser>(TUser user, string userId)
        where TUser : class
    {
        switch (user)
        {
            case IdentityUser<string> stringKeyed:
                stringKeyed.Id = userId;
                break;
            case IdentityUser<Guid> guidKeyed:
                guidKeyed.Id = Guid.Parse(userId);
                break;
            default:
                // Same refusal as CreateUserIdString: not an IdentityUser at all, or a key type that cannot be chosen first.
                _ = TypeHelper.FindKeyType(typeof(TUser));
                throw new NotSupportedException(
                    "Passwordless passkey registration requires IdentityUser with a string or Guid key " +
                    "so the user id can be chosen before CreateAsync.");
        }
    }
}
