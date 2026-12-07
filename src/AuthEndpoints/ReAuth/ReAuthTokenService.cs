using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.ReAuth;

internal sealed partial class ReAuthTokenService
{
    private readonly IDataProtector _protector;
    private readonly TimeProvider _timeProvider;
    private readonly AuthEndpointsReAuthOptions _options;

    public ReAuthTokenService(
        IDataProtectionProvider dataProtectionProvider,
        TimeProvider timeProvider,
        IOptions<AuthEndpointsReAuthOptions> options)
    {
        _protector = dataProtectionProvider.CreateProtector("AuthEndpoints.ReAuth.Bearer.v1");
        _timeProvider = timeProvider;
        _options = options.Value;
    }

    public string CreateToken(IEnumerable<Claim> claims)
        => CreateToken(claims, _timeProvider.GetUtcNow().Add(_options.Lifetime));

    /// <summary>Creates a token that expires at <paramref name="expires"/>, for renewing a proof without extending it.</summary>
    public string CreateToken(IEnumerable<Claim> claims, DateTimeOffset expires)
    {
        var payload = new ReAuthTokenPayload(
            expires.ToUnixTimeSeconds(),
            claims.Select(c => new ReAuthClaim(c.Type, c.Value)).ToArray());

        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, PayloadJson.Default.ReAuthTokenPayload);
        return Base64UrlEncode(_protector.Protect(bytes));
    }

    public ClaimsPrincipal? Unprotect(string token) => Unprotect(token, out _);

    public ClaimsPrincipal? Unprotect(string token, out DateTimeOffset expiresUtc)
    {
        expiresUtc = default;
        try
        {
            var bytes = _protector.Unprotect(Base64UrlDecode(token));
            var payload = JsonSerializer.Deserialize(bytes, PayloadJson.Default.ReAuthTokenPayload);
            if (payload is null)
            {
                return null;
            }

            var expires = DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresUnix);
            if (_timeProvider.GetUtcNow() >= expires)
            {
                return null;
            }

            expiresUtc = expires;
            var identity = new ClaimsIdentity(
                payload.Claims.Select(c => new Claim(c.Type, c.Value)),
                AuthEndpoints.Identity.AuthEndpointsConstants.ReAuthBearerScheme);

            return new ClaimsPrincipal(identity);
        }
        catch
        {
            return null;
        }
    }

    private static string Base64UrlEncode(byte[] input) =>
        Convert.ToBase64String(input).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }

        return Convert.FromBase64String(padded);
    }

    private sealed record ReAuthTokenPayload(long ExpiresUnix, ReAuthClaim[] Claims);
    private sealed record ReAuthClaim(string Type, string Value);

    // Source-generated, so the token needs no reflection (Native AOT). Default options, as before.
    [JsonSerializable(typeof(ReAuthTokenPayload))]
    private sealed partial class PayloadJson : JsonSerializerContext;
}
