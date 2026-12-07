using System.ComponentModel;
using System.Globalization;

namespace AuthEndpoints.OpenIddict.Tests;

/// <summary>
/// User ids travel as strings (claims, routes) and are parsed back to the Identity key type. String, Guid and integer keys
/// are parsed directly, without a TypeConverter, so they survive trimming and Native AOT; other key types still use their
/// converter.
/// </summary>
public sealed class OAuthUserKeysTests
{
    [Fact]
    public void Common_key_types_round_trip()
    {
        RoundTrip("user-1");
        RoundTrip(Guid.NewGuid());
        RoundTrip(42);
        RoundTrip(long.MaxValue);
        RoundTrip((short)-7);
    }

    [Fact]
    public void Values_that_are_not_keys_are_refused()
    {
        Assert.False(OAuthUserKeys<string>.TryParse(null, out _));
        Assert.False(OAuthUserKeys<string>.TryParse("", out _));
        Assert.False(OAuthUserKeys<Guid>.TryParse("not-a-guid", out _));
        Assert.False(OAuthUserKeys<int>.TryParse("12x", out _));
        Assert.False(OAuthUserKeys<int>.TryParse("99999999999", out _));
        Assert.False(OAuthUserKeys<short>.TryParse("40000", out _));
    }

    [Fact]
    public void Integer_keys_are_parsed_with_the_invariant_culture()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            // A culture whose negative sign is not '-' would otherwise refuse the formatted id.
            CultureInfo.CurrentCulture = new CultureInfo("sv-SE");
            Assert.True(OAuthUserKeys<int>.TryParse(OAuthUserKeys<int>.Format(-5), out var key));
            Assert.Equal(-5, key);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public void Other_key_types_use_their_type_converter()
    {
        Assert.True(OAuthUserKeys<TenantKey>.TryParse("acme:7", out var key));
        Assert.Equal(new TenantKey("acme", 7), key);
        Assert.False(OAuthUserKeys<TenantKey>.TryParse("no-separator", out _));
    }

    private static void RoundTrip<TKey>(TKey value)
        where TKey : IEquatable<TKey>
    {
        Assert.True(OAuthUserKeys<TKey>.TryParse(OAuthUserKeys<TKey>.Format(value), out var parsed));
        Assert.Equal(value, parsed);
    }

    [TypeConverter(typeof(TenantKeyConverter))]
    private sealed record TenantKey(string Tenant, int Number);

    private sealed class TenantKeyConverter : TypeConverter
    {
        public override bool CanConvertFrom(ITypeDescriptorContext? context, Type sourceType)
            => sourceType == typeof(string);

        public override object ConvertFrom(ITypeDescriptorContext? context, CultureInfo? culture, object value)
        {
            var parts = ((string)value).Split(':');
            return parts.Length == 2
                ? new TenantKey(parts[0], int.Parse(parts[1], CultureInfo.InvariantCulture))
                : throw new FormatException("Expected tenant:number.");
        }
    }
}
