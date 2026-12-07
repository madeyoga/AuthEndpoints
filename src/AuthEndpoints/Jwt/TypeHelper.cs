using Microsoft.AspNetCore.Identity;

// Compiled into AuthEndpoints and, as a linked file, into the add-on packages that need the user's key type.
// Each copy is internal: the add-ons accept any 5.x core, so they must not depend on its internals.
#if AUTHENDPOINTS_ADDON
namespace AuthEndpoints.Internal;
#else
namespace AuthEndpoints.Jwt;
#endif

internal static class TypeHelper
{
    public static Type? FindGenericBaseType(Type currentType, Type genericBaseType)
    {
        Type? type = currentType;
        while (type != null)
        {
            var genericType = type.IsGenericType ? type.GetGenericTypeDefinition() : null;
            if (genericType != null && genericType == genericBaseType)
            {
                return type;
            }
            type = type.BaseType;
        }
        return null;
    }

    public static Type FindKeyType(Type userType)
    {
        var identityUserType = FindGenericBaseType(userType, typeof(IdentityUser<>));
        if (identityUserType == null)
        {
            throw NotIdentityUser(userType);
        }
        var keyType = identityUserType.GenericTypeArguments.First();
        return keyType;
    }

    // One message for every place that rejects a user type, so it always names the type and the fix.
    public static InvalidOperationException NotIdentityUser(Type userType) =>
        new($"{userType.Name} must derive from IdentityUser<TKey> to use AuthEndpoints.");
}
