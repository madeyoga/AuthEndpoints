using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace AuthEndpoints.OpenIddict;

/// <summary>
/// Source-generated JSON metadata for the request and response bodies of the OAuth server routes: consent, connected
/// apps, developer apps, dynamic client registration and userinfo.
/// <para>
/// <c>AddOAuthServer</c> appends <see cref="TypeInfoResolver"/> to the HTTP JSON options
/// (<see cref="JsonOptions.SerializerOptions"/>), so a Native AOT app, where reflection-based serialization is off,
/// reads and writes these bodies with no setup. It is appended after the resolvers already there: an app that still
/// serializes with reflection keeps doing so. Add it to the chain yourself when you serialize with other options.
/// </para>
/// </summary>
public static class OAuthServerJson
{
    /// <summary>The metadata for every OAuth server request and response body.</summary>
    public static IJsonTypeInfoResolver TypeInfoResolver => OAuthServerEndpointsJsonContext.Default;

    /// <summary>Appends <see cref="TypeInfoResolver"/> to the HTTP JSON options once. Safe to call more than once.</summary>
    internal static IServiceCollection AddOAuthServerJson(this IServiceCollection services)
    {
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IConfigureOptions<JsonOptions>, AppendResolver>());
        return services;
    }

    private sealed class AppendResolver : IConfigureOptions<JsonOptions>
    {
        public void Configure(JsonOptions options)
        {
            var chain = options.SerializerOptions.TypeInfoResolverChain;
            if (!chain.Contains(OAuthServerEndpointsJsonContext.Default))
            {
                chain.Add(OAuthServerEndpointsJsonContext.Default);
            }
        }
    }
}

// Every body an OAuth server route reads or writes through the HTTP JSON options. Lists are returned as arrays.
// Protocol documents with fixed names (errors, client registration, protected resource metadata) are written with
// OAuthJsonContext directly and are listed here only where a route also reads them.
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(RegisterClientBody))]
[JsonSerializable(typeof(DeveloperAppBody))]
[JsonSerializable(typeof(OAuthConsentCard))]
[JsonSerializable(typeof(OAuthConsentRedirect))]
[JsonSerializable(typeof(OAuthConnectedApp[]))]
[JsonSerializable(typeof(OAuthDeveloperAppInfo))]
[JsonSerializable(typeof(OAuthDeveloperAppInfo[]))]
[JsonSerializable(typeof(OAuthDeveloperAppSecret))]
// Userinfo: claim values are strings and booleans.
[JsonSerializable(typeof(Dictionary<string, object>))]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(bool))]
// Problems. ASP.NET Core writes them through these options too, and has no metadata for them under Native AOT unless the
// app calls AddProblemDetails.
[JsonSerializable(typeof(Microsoft.AspNetCore.Mvc.ProblemDetails))]
[JsonSerializable(typeof(HttpValidationProblemDetails))]
internal sealed partial class OAuthServerEndpointsJsonContext : JsonSerializerContext;
