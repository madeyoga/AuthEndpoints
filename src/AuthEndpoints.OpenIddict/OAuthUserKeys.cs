using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace AuthEndpoints.OpenIddict;

/// <summary>Converts the string user ids AuthEndpoints passes around to and from the Identity key type.</summary>
internal static class OAuthUserKeys<TKey>
    where TKey : IEquatable<TKey>
{
    public static bool TryParse(string? value, out TKey key)
    {
        key = default!;
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        // The key types Identity apps use, parsed directly so no TypeConverter is needed (trimming, Native AOT). Each
        // branch is a constant per TKey, so the others are compiled away.
        if (typeof(TKey) == typeof(string))
        {
            key = (TKey)(object)value;
            return true;
        }

        if (typeof(TKey) == typeof(Guid))
        {
            return Parsed(Guid.TryParse(value, out var guid), guid, out key);
        }

        if (typeof(TKey) == typeof(int))
        {
            return Parsed(int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number), number, out key);
        }

        if (typeof(TKey) == typeof(long))
        {
            return Parsed(long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number), number, out key);
        }

        if (typeof(TKey) == typeof(short))
        {
            return Parsed(short.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number), number, out key);
        }

        return TryConvert(value, out key);
    }

    private static bool Parsed<TValue>(bool parsed, TValue value, out TKey key)
    {
        key = parsed ? (TKey)(object)value! : default!;
        return parsed;
    }

    // Any other key type goes through its TypeConverter, as Identity's own stores do (UserStoreBase.ConvertIdFromString).
    [UnconditionalSuppressMessage(
        "Trimming",
        "IL2026",
        Justification = "Identity's stores convert TKey with the same TypeConverter and annotate TKey with DynamicallyAccessedMembers(All), so an app with Identity stores keeps it. String, Guid and integer keys never get here.")]
    [UnconditionalSuppressMessage(
        "Trimming",
        "IL2087",
        Justification = "See IL2026 above: the converter of a custom key type is kept by Identity's own annotation on TKey.")]
    private static bool TryConvert(string value, out TKey key)
    {
        key = default!;
        try
        {
            var converted = TypeDescriptor.GetConverter(typeof(TKey)).ConvertFromInvariantString(value);
            if (converted is TKey typed)
            {
                key = typed;
                return true;
            }
        }
        catch (Exception ex) when (ex is FormatException or NotSupportedException or ArgumentException)
        {
        }

        return false;
    }

    public static string Format(TKey key)
        => Convert.ToString(key, CultureInfo.InvariantCulture) ?? string.Empty;
}
