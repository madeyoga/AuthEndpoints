using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using AuthEndpoints.EmailCode;
using AuthEndpoints.External.OAuth;
using AuthEndpoints.Identity;
using AuthEndpoints.Jwt;
using AuthEndpoints.Passkey;
using AuthEndpoints.ReAuth;
using AuthEndpoints.Sessions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace AuthEndpoints;

/// <summary>
/// Source-generated JSON metadata for the request and response bodies of the AuthEndpoints routes.
/// <para>
/// The <c>Add…</c> methods append <see cref="TypeInfoResolver"/> to the HTTP JSON options
/// (<see cref="JsonOptions.SerializerOptions"/>), so a Native AOT app, where reflection-based serialization is off,
/// reads and writes these bodies with no setup. It is appended after the resolvers already there: an app that still
/// serializes with reflection keeps doing so. Add it to the chain yourself when you serialize with other options.
/// </para>
/// </summary>
public static class AuthEndpointsJson
{
    /// <summary>The metadata for every AuthEndpoints request and response body.</summary>
    public static IJsonTypeInfoResolver TypeInfoResolver => AuthEndpointsJsonContext.Default;

    /// <summary>Appends <see cref="TypeInfoResolver"/> to the HTTP JSON options once. Safe to call more than once.</summary>
    internal static IServiceCollection AddAuthEndpointsJson(this IServiceCollection services)
    {
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IConfigureOptions<JsonOptions>, AppendResolver>());
        return services;
    }

    private sealed class AppendResolver : IConfigureOptions<JsonOptions>
    {
        public void Configure(JsonOptions options)
        {
            var chain = options.SerializerOptions.TypeInfoResolverChain;
            if (!chain.Contains(AuthEndpointsJsonContext.Default))
            {
                chain.Add(AuthEndpointsJsonContext.Default);
            }
        }
    }
}

// Every body an AuthEndpoints route reads or writes. Collections are listed by the type the route returns at run time.
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
// Password, account and two-factor
[JsonSerializable(typeof(PasswordLoginRequest))]
[JsonSerializable(typeof(PasswordRegisterRequest))]
[JsonSerializable(typeof(BearerRefreshRequest))]
[JsonSerializable(typeof(ConfirmationEmailRequest))]
[JsonSerializable(typeof(PasswordRecoveryRequest))]
[JsonSerializable(typeof(PasswordResetRequest))]
[JsonSerializable(typeof(SetPasswordRequest))]
[JsonSerializable(typeof(AccountInfoRequest))]
[JsonSerializable(typeof(AccountInfoResponse))]
[JsonSerializable(typeof(TwoFactorSettingsRequest))]
[JsonSerializable(typeof(TwoFactorSettingsResponse))]
[JsonSerializable(typeof(TwoFactorStatusResponse))]
[JsonSerializable(typeof(AuthenticatorRecoveryRequest))]
[JsonSerializable(typeof(AuthenticatorRecoveryResponse))]
[JsonSerializable(typeof(AuthenticatorRecoveryCompleteRequest))]
[JsonSerializable(typeof(CsrfTokenResponse))]
// ReAuth
[JsonSerializable(typeof(ConfirmIdentityRequest))]
[JsonSerializable(typeof(ConfirmIdentityResponse))]
[JsonSerializable(typeof(AuthMethodsResponse))]
// Email code
[JsonSerializable(typeof(EmailCodeSendRequest))]
[JsonSerializable(typeof(EmailCodeSendResponse))]
[JsonSerializable(typeof(EmailCodeVerifyRequest))]
// Passkeys
[JsonSerializable(typeof(PasskeyVerifyAndStoreRequest))]
[JsonSerializable(typeof(PasskeyRenameRequest))]
[JsonSerializable(typeof(PasskeyRegisterOptionsRequest))]
[JsonSerializable(typeof(PasskeyRequestOptionsRequest))]
[JsonSerializable(typeof(PasskeyRegisterRequest))]
[JsonSerializable(typeof(PasskeyLoginRequest))]
[JsonSerializable(typeof(PasskeyCredentialResponse))]
[JsonSerializable(typeof(PasskeyListResponse))]
// Simple JWT
[JsonSerializable(typeof(SimpleJwtRefreshTokenRequest))]
[JsonSerializable(typeof(SimpleJwtTokenResponse))]
[JsonSerializable(typeof(SimpleJwtAccessTokenResponse))]
[JsonSerializable(typeof(SimpleJwtErrorResponse))]
[JsonSerializable(typeof(SimpleJwtInvalidRequestResponse))]
// External sign-in and active sessions
[JsonSerializable(typeof(List<ExternalProviderListItem>))]
[JsonSerializable(typeof(List<ExternalLoginListItem>))]
[JsonSerializable(typeof(List<ActiveSessionInfo>))]
[JsonSerializable(typeof(RevokeOtherSessionsResponse))]
// Problems. ASP.NET Core writes them through these options too, and has no metadata for them under Native AOT unless the
// app calls AddProblemDetails. Extension values are strings (traceId) and booleans (requiresTwoFactor).
[JsonSerializable(typeof(Microsoft.AspNetCore.Mvc.ProblemDetails))]
[JsonSerializable(typeof(HttpValidationProblemDetails))]
[JsonSerializable(typeof(bool))]
// Plain-text bad requests, for example the CSRF failure.
[JsonSerializable(typeof(string))]
internal sealed partial class AuthEndpointsJsonContext : JsonSerializerContext;
