using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using HttpJsonOptions = Microsoft.AspNetCore.Http.Json.JsonOptions;

namespace AuthEndpoints.OpenIddict.Tests;

/// <summary>
/// #409: the OAuth server routes' bodies have source-generated JSON metadata, appended to the HTTP JSON options by
/// <c>AddOAuthServer</c>. The whole suite also runs with only source-generated resolvers on the server
/// (tests/Shared/SourceGeneratedJsonOnly.cs).
/// </summary>
public sealed class OAuthServerJsonTests
{
    private static readonly JsonSerializerOptions Reflection = new(JsonSerializerDefaults.Web);

    private static readonly JsonSerializerOptions SourceGenerated = new(JsonSerializerDefaults.Web)
    {
        TypeInfoResolver = OAuthServerJson.TypeInfoResolver,
    };

    [Fact]
    public void AddOAuthServer_appends_its_resolver_once_after_reflection()
    {
        var services = new ServiceCollection();
        services.AddAuthEndpoints<IdentityUser, string>().AddPassword();
        services.AddOAuthServer<IdentityUser, string>();

        using var provider = services.BuildServiceProvider();
        var chain = provider.GetRequiredService<IOptions<HttpJsonOptions>>().Value.SerializerOptions.TypeInfoResolverChain.ToList();

        // Each package appends its own resolver, once.
        Assert.Single(chain, resolver => ReferenceEquals(resolver, OAuthServerJson.TypeInfoResolver));
        Assert.Single(chain, resolver => ReferenceEquals(resolver, AuthEndpointsJson.TypeInfoResolver));
        Assert.True(
            chain.FindIndex(resolver => resolver is DefaultJsonTypeInfoResolver)
                < chain.FindIndex(resolver => ReferenceEquals(resolver, OAuthServerJson.TypeInfoResolver)));
    }

    // Userinfo is a Dictionary<string, object>: its values are written by their runtime type.
    [Fact]
    public void Userinfo_claims_write_the_same_json()
    {
        var claims = new Dictionary<string, object> { ["sub"] = "user-1", ["email"] = "a@b.test", ["email_verified"] = true };

        Assert.Equal(JsonSerializer.Serialize(claims, Reflection), JsonSerializer.Serialize(claims, SourceGenerated));
    }

    // List routes return arrays, so a host's own IReadOnlyList<T> implementation is written the same way.
    [Fact]
    public void Lists_and_problems_write_the_same_json()
    {
        OAuthConnectedApp[] apps = [new("auth-1", "client-1", "Client", "public", ["openid", "api"])];
        Assert.Equal(JsonSerializer.Serialize(apps, Reflection), JsonSerializer.Serialize(apps, SourceGenerated));

        var redirect = new OAuthConsentRedirect("https://client.test/cb?code=x");
        Assert.Equal(JsonSerializer.Serialize(redirect, Reflection), JsonSerializer.Serialize(redirect, SourceGenerated));

        var problem = new ProblemDetails { Status = 409, Title = "App limit reached", Detail = "Delete an app before registering another." };
        Assert.Equal(JsonSerializer.Serialize(problem, Reflection), JsonSerializer.Serialize(problem, SourceGenerated));
    }
}
