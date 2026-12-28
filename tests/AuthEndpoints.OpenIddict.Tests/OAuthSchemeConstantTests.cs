using OpenIddict.Validation.AspNetCore;

namespace AuthEndpoints.OpenIddict.Tests;

public class OAuthSchemeConstantTests
{
    [Fact]
    public void AccessTokenScheme_IsTheOpenIddictValidationScheme()
    {
        Assert.Equal(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme, OAuthServerConstants.AccessTokenScheme);
    }

    [Fact]
    public void OpenIddict_HasNoObsoleteMembers()
    {
        // 5.0 removed what the 4.0 previews marked obsolete. The compiler marks the constructors of types with
        // required members itself; those are not deprecations.
        const System.Reflection.BindingFlags flags = System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic
            | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.DeclaredOnly;
        var markers = typeof(OAuthServerConstants).Assembly.GetTypes()
            .SelectMany(type => type.GetMembers(flags).Prepend(type))
            .Select(member => (Member: member, Obsolete: (ObsoleteAttribute?)Attribute.GetCustomAttribute(member, typeof(ObsoleteAttribute), inherit: false)))
            .Where(pair => pair.Obsolete is not null
                && !(pair.Obsolete.Message ?? "").StartsWith("Constructors of types with required members", StringComparison.Ordinal))
            .Select(pair => (pair.Member.DeclaringType?.Name ?? "") + "." + pair.Member.Name)
            .ToArray();

        Assert.Empty(markers);
    }
}
