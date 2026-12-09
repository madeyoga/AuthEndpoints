using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using AuthEndpoints.ReAuth;
using AuthEndpoints.Sessions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace AuthEndpoints.Identity;

/// <summary>
/// The narrow flow a recovery code opens: replace a lost authenticator.
/// <c>POST /manage/2fa/recovery</c> spends one recovery code and returns a short grant plus a candidate key.
/// <c>POST /manage/2fa/recovery/complete</c> takes the grant and a code from the new authenticator, then stores the
/// new key, rotates the recovery codes and the security stamp. The old authenticator keeps working until then.
/// The grant is bound to the user, the security stamp, and the active session (<c>ae_sid</c>) when there is one.
/// It is not a ReAuth proof and unlocks nothing else.
/// </summary>
internal static class AuthenticatorRecoveryEndpoints<TUser>
    where TUser : class, new()
{
    internal const string GrantInvalidTitle = "RecoveryGrantInvalid";
    private const int RecoveryCodeCount = 10;

    public static async Task<Results<Ok<AuthenticatorRecoveryResponse>, UnauthorizedHttpResult, ValidationProblem, NotFound>> Start(
        ClaimsPrincipal principal,
        AuthenticatorRecoveryRequest request,
        HttpContext context)
    {
        var services = context.RequestServices;
        var userManager = services.GetRequiredService<UserManager<TUser>>();
        if (await userManager.GetUserAsync(principal) is not { } user)
        {
            return TypedResults.NotFound();
        }

        NoStore(context);
        if (string.IsNullOrWhiteSpace(request.TwoFactorRecoveryCode))
        {
            return IdentityApiEndpoints<TUser>.CreateValidationProblem(
                "TwoFactorRecoveryCodeRequired",
                "A recovery code is required.");
        }

        if (!userManager.SupportsUserAuthenticatorKey || !userManager.SupportsUserTwoFactorRecoveryCodes)
        {
            return TypedResults.NotFound();
        }

        // Recovery codes are a second factor: they prove nothing while two-factor authentication is off.
        if (!await userManager.GetTwoFactorEnabledAsync(user))
        {
            return TypedResults.Unauthorized();
        }

        if (userManager.SupportsUserLockout && await userManager.IsLockedOutAsync(user))
        {
            return TypedResults.Unauthorized();
        }

        var redeemed = await userManager.RedeemTwoFactorRecoveryCodeAsync(user, request.TwoFactorRecoveryCode);
        await CountAttemptAsync(userManager, user, redeemed.Succeeded);
        if (!redeemed.Succeeded)
        {
            return TypedResults.Unauthorized();
        }

        var grants = services.GetRequiredService<AuthenticatorRecoveryGrants>();
        var candidateKey = userManager.GenerateNewAuthenticatorKey();
        var (grant, lifetime) = grants.Create(
            await userManager.GetUserIdAsync(user),
            userManager.SupportsUserSecurityStamp ? await userManager.GetSecurityStampAsync(user) : null,
            SessionId(principal),
            candidateKey);

        return TypedResults.Ok(new AuthenticatorRecoveryResponse
        {
            RecoveryGrant = grant,
            SharedKey = candidateKey,
            ExpiresInSeconds = (int)lifetime.TotalSeconds,
            RecoveryCodesLeft = await userManager.CountRecoveryCodesAsync(user),
        });
    }

    public static async Task<Results<Ok<TwoFactorSettingsResponse>, ValidationProblem, ProblemHttpResult, UnauthorizedHttpResult, NotFound>> Complete(
        ClaimsPrincipal principal,
        AuthenticatorRecoveryCompleteRequest request,
        HttpContext context)
    {
        var services = context.RequestServices;
        var signInManager = services.GetRequiredService<SignInManager<TUser>>();
        var userManager = signInManager.UserManager;
        if (await userManager.GetUserAsync(principal) is not { } user)
        {
            return TypedResults.NotFound();
        }

        NoStore(context);
        if (string.IsNullOrWhiteSpace(request.RecoveryGrant) || string.IsNullOrWhiteSpace(request.TwoFactorCode))
        {
            return IdentityApiEndpoints<TUser>.CreateValidationProblem(
                "RecoveryGrantRequired",
                "A recovery grant and a code from the new authenticator are required.");
        }

        if (userManager.SupportsUserLockout && await userManager.IsLockedOutAsync(user))
        {
            return TypedResults.Unauthorized();
        }

        var stampBefore = userManager.SupportsUserSecurityStamp ? await userManager.GetSecurityStampAsync(user) : null;
        var grants = services.GetRequiredService<AuthenticatorRecoveryGrants>();
        var candidateKey = grants.Read(
            request.RecoveryGrant,
            await userManager.GetUserIdAsync(user),
            stampBefore,
            SessionId(principal));
        if (candidateKey is null || !await userManager.GetTwoFactorEnabledAsync(user))
        {
            return TypedResults.Problem(
                title: GrantInvalidTitle,
                detail: "The recovery grant is invalid or expired. Start again with a recovery code.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        if (!AuthenticatorCode.Matches(candidateKey, request.TwoFactorCode, now))
        {
            // The caller holds the key, so a wrong code is an enrollment mistake, not a guess: no lockout count,
            // as when POST /manage/2fa turns two-factor on.
            return IdentityApiEndpoints<TUser>.CreateValidationProblem(
                "InvalidTwoFactorCode",
                "The code does not match the new authenticator key.");
        }

        if (services.GetRequiredService<IUserStore<TUser>>() is not IUserAuthenticatorKeyStore<TUser> keyStore)
        {
            return TypedResults.NotFound();
        }

        var reauthBefore = await ReAuthProofRenewal.CaptureAsync(context);
        await keyStore.SetAuthenticatorKeyAsync(user, candidateKey, context.RequestAborted);
        // Saves the key and rotates the stamp, which also ends the grant and the other sessions.
        var updated = await userManager.UpdateSecurityStampAsync(user);
        if (!updated.Succeeded)
        {
            return IdentityApiEndpoints<TUser>.CreateValidationProblem(updated);
        }

        var recoveryCodes = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, RecoveryCodeCount))?.ToArray();
        await ReAuthProofRenewal.KeepCallerSignedInAsync(context, userManager, user, reauthBefore, stampBefore);
        await AccountSecurityNotifications.NotifyAsync(
            services, userManager, user, AccountSecurityEventKind.AuthenticatorRecovered, context.RequestAborted);

        return TypedResults.Ok(new TwoFactorSettingsResponse
        {
            SharedKey = string.Empty,
            RecoveryCodes = recoveryCodes,
            RecoveryCodesLeft = recoveryCodes?.Length ?? await userManager.CountRecoveryCodesAsync(user),
            IsTwoFactorEnabled = await userManager.GetTwoFactorEnabledAsync(user),
            IsMachineRemembered = await signInManager.IsTwoFactorClientRememberedAsync(user),
        });
    }

    private static string? SessionId(ClaimsPrincipal principal)
        => principal.FindFirst(ActiveSessionRequest.ClaimType)?.Value;

    private static void NoStore(HttpContext context)
    {
        context.Response.Headers[HeaderNames.CacheControl] = "no-store";
        context.Response.Headers[HeaderNames.Pragma] = "no-cache";
    }

    private static async Task CountAttemptAsync(UserManager<TUser> userManager, TUser user, bool valid)
    {
        if (!userManager.SupportsUserLockout)
        {
            return;
        }

        if (valid)
        {
            await userManager.ResetAccessFailedCountAsync(user);
        }
        else
        {
            await userManager.AccessFailedAsync(user);
        }
    }
}

/// <summary>Creates and reads the Data Protection grant of the authenticator-recovery flow.</summary>
internal sealed partial class AuthenticatorRecoveryGrants
{
    internal const string Purpose = "AuthEndpoints.TwoFactor.Recovery.v1";

    private readonly IDataProtector _protector;
    private readonly TimeProvider _time;
    private readonly IOptions<AuthEndpointsReAuthOptions> _options;

    public AuthenticatorRecoveryGrants(
        IDataProtectionProvider dataProtection,
        TimeProvider time,
        IOptions<AuthEndpointsReAuthOptions> options)
    {
        _protector = dataProtection.CreateProtector(Purpose);
        _time = time;
        _options = options;
    }

    /// <summary>The grant lives as long as a ReAuth proof (<see cref="AuthEndpointsReAuthOptions.Lifetime"/>).</summary>
    public (string Grant, TimeSpan Lifetime) Create(string userId, string? stamp, string? sessionId, string candidateKey)
    {
        var lifetime = _options.Value.Lifetime;
        var payload = new GrantPayload(
            userId,
            stamp,
            sessionId,
            candidateKey,
            _time.GetUtcNow().Add(lifetime).ToUnixTimeSeconds());
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, GrantJson.Default.GrantPayload);
        return (WebEncoders.Base64UrlEncode(_protector.Protect(bytes)), lifetime);
    }

    /// <summary>Returns the candidate key when the grant is genuine, unexpired, and bound to this user, stamp and session.</summary>
    public string? Read(string grant, string userId, string? stamp, string? sessionId)
    {
        GrantPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize(
                _protector.Unprotect(WebEncoders.Base64UrlDecode(grant)),
                GrantJson.Default.GrantPayload);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or JsonException)
        {
            return null;
        }

        if (payload is null
            || _time.GetUtcNow().ToUnixTimeSeconds() >= payload.ExpiresUnix
            || !string.Equals(payload.UserId, userId, StringComparison.Ordinal)
            || !string.Equals(payload.Stamp, stamp, StringComparison.Ordinal)
            || !string.Equals(payload.SessionId, sessionId, StringComparison.Ordinal)
            || string.IsNullOrEmpty(payload.Key))
        {
            return null;
        }

        return payload.Key;
    }

    internal sealed record GrantPayload(string UserId, string? Stamp, string? SessionId, string Key, long ExpiresUnix);

    [JsonSerializable(typeof(GrantPayload))]
    private sealed partial class GrantJson : JsonSerializerContext;
}

/// <summary>
/// Checks a code against an authenticator key that is not stored yet, the same way Identity's
/// <see cref="AuthenticatorTokenProvider{TUser}"/> checks the stored key: RFC 6238, Base32 key, HMAC-SHA1,
/// 30-second steps, six digits, and two steps of drift either way.
/// </summary>
internal static class AuthenticatorCode
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static bool Matches(string base32Key, string code, DateTimeOffset now)
    {
        if (!int.TryParse(code.Replace(" ", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal), out var expected)
            || TryFromBase32(base32Key) is not { } key)
        {
            return false;
        }

        var timestep = now.ToUnixTimeSeconds() / 30;
        var matched = false;
        for (var i = -2; i <= 2; i++)
        {
            // Check every step so the time does not depend on which one matched.
            matched |= Compute(key, (ulong)(timestep + i)) == expected;
        }

        return matched;
    }

    internal static int Compute(byte[] key, ulong timestep)
    {
        Span<byte> counter = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(counter, timestep);
        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        HMACSHA1.HashData(key, counter, hash);
        var offset = hash[^1] & 0x0f;
        var binary = ((hash[offset] & 0x7f) << 24)
            | (hash[offset + 1] << 16)
            | (hash[offset + 2] << 8)
            | hash[offset + 3];
        return binary % 1_000_000;
    }

    internal static byte[]? TryFromBase32(string input)
    {
        var trimmed = input.Trim().TrimEnd('=').ToUpperInvariant();
        var output = new byte[trimmed.Length * 5 / 8];
        var buffer = 0;
        var bits = 0;
        var index = 0;
        foreach (var c in trimmed)
        {
            var value = Base32Alphabet.IndexOf(c);
            if (value < 0)
            {
                return null;
            }

            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                output[index++] = (byte)(buffer >> bits);
                buffer &= (1 << bits) - 1;
            }
        }

        return output;
    }
}
