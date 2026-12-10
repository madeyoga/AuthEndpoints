using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthEndpoints.Passkey;

/// <summary>
/// The pending second step of a passkey sign-in that needs two-factor authentication. A passkey assertion cannot be
/// sent again, so the first step returns this ticket and the client sends it back with the code. The ticket is not a
/// sign-in and not a ReAuth proof: it only names the user whose passkey was verified, and a security-stamp change
/// voids it.
/// </summary>
internal sealed partial class PasskeyTwoFactorTickets
{
    public const string Purpose = "AuthEndpoints.Passkey.TwoFactor.v1";
    public const string PasskeyMethod = "passkey";
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private readonly IDataProtector _protector;
    private readonly TimeProvider _timeProvider;

    public PasskeyTwoFactorTickets(IDataProtectionProvider dataProtectionProvider, TimeProvider timeProvider)
    {
        _protector = dataProtectionProvider.CreateProtector(Purpose);
        _timeProvider = timeProvider;
    }

    public string Create(string userId, string? securityStamp, bool? useCookies, bool? useSessionCookies)
        => Create(userId, securityStamp, useCookies, useSessionCookies, _timeProvider.GetUtcNow().Add(Lifetime));

    internal string Create(
        string userId,
        string? securityStamp,
        bool? useCookies,
        bool? useSessionCookies,
        DateTimeOffset expires)
    {
        var payload = new Ticket(
            userId,
            securityStamp ?? string.Empty,
            PasskeyMethod,
            expires.ToUnixTimeSeconds(),
            useCookies,
            useSessionCookies);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, TicketJson.Default.Ticket);
        return WebEncoders.Base64UrlEncode(_protector.Protect(bytes));
    }

    /// <summary>Returns the ticket, or null when it is malformed, tampered, for another method, or expired.</summary>
    public Ticket? Read(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        try
        {
            var bytes = _protector.Unprotect(WebEncoders.Base64UrlDecode(value));
            var ticket = JsonSerializer.Deserialize(bytes, TicketJson.Default.Ticket);
            if (ticket is null
                || string.IsNullOrEmpty(ticket.UserId)
                || !string.Equals(ticket.Method, PasskeyMethod, StringComparison.Ordinal)
                || _timeProvider.GetUtcNow() >= DateTimeOffset.FromUnixTimeSeconds(ticket.ExpiresUnix))
            {
                return null;
            }

            return ticket;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or JsonException)
        {
            return null;
        }
    }

    public static bool StampMatches(Ticket ticket, string? currentStamp)
    {
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(ticket.SecurityStamp),
            Encoding.UTF8.GetBytes(currentStamp ?? string.Empty));
    }

    internal sealed record Ticket(
        string UserId,
        string SecurityStamp,
        string Method,
        long ExpiresUnix,
        bool? UseCookies,
        bool? UseSessionCookies);

    // Source-generated, so the ticket needs no reflection (Native AOT).
    [JsonSerializable(typeof(Ticket))]
    private sealed partial class TicketJson : JsonSerializerContext;
}
