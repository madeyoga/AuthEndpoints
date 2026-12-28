using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using AuthEndpoints.Identity;
using AuthEndpoints.Jwt;
using AuthEndpoints.ReAuth;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using HttpJsonOptions = Microsoft.AspNetCore.Http.Json.JsonOptions;

namespace AuthEndpoints.Tests;

/// <summary>
/// #409: the routes' bodies have source-generated JSON metadata, appended to the HTTP JSON options by the <c>Add…</c>
/// methods. The whole suites also run with only these resolvers on the server (tests/Shared/SourceGeneratedJsonOnly.cs).
/// </summary>
public class AuthEndpointsJsonTests
{
    private static readonly JsonSerializerOptions Reflection = new(JsonSerializerDefaults.Web);

    private static readonly JsonSerializerOptions SourceGenerated = new(JsonSerializerDefaults.Web)
    {
        TypeInfoResolver = AuthEndpointsJson.TypeInfoResolver,
    };

    // These bodies were anonymous objects, which no source-generated context can describe. The named types write the
    // same JSON.
    [Fact]
    public void The_bodies_that_were_anonymous_write_the_same_json()
    {
        Assert.Equal(
            JsonSerializer.Serialize(new { CsrfToken = "token" }, Reflection),
            JsonSerializer.Serialize(new CsrfTokenResponse("token"), SourceGenerated));
        Assert.Equal(
            JsonSerializer.Serialize(new { CsrfToken = (string?)null }, Reflection),
            JsonSerializer.Serialize(new CsrfTokenResponse(null), SourceGenerated));
        Assert.Equal(
            JsonSerializer.Serialize(
                new { error = "invalid_request", error_description = "The request is missing a required body username or password" },
                Reflection),
            JsonSerializer.Serialize(SimpleJwtInvalidRequestResponse.MissingCredentials, SourceGenerated));
        Assert.Equal(
            JsonSerializer.Serialize(new { AccessToken = "access" }, Reflection),
            JsonSerializer.Serialize(new SimpleJwtAccessTokenResponse("access"), SourceGenerated));
    }

    // ASP.NET Core has no metadata for problem details under Native AOT unless the app calls AddProblemDetails.
    [Fact]
    public void Problems_are_covered_with_their_extension_values()
    {
        var problem = new ProblemDetails { Status = 401, Title = "Two-factor required" };
        problem.Extensions["requiresTwoFactor"] = true;
        problem.Extensions["traceId"] = "00-trace";

        Assert.Equal(JsonSerializer.Serialize(problem, Reflection), JsonSerializer.Serialize(problem, SourceGenerated));

        var validation = new HttpValidationProblemDetails(new Dictionary<string, string[]> { ["Email"] = ["Required."] });
        Assert.Equal(JsonSerializer.Serialize(validation, Reflection), JsonSerializer.Serialize(validation, SourceGenerated));
    }

    [Fact]
    public void Route_bodies_read_back_from_source_generated_metadata()
    {
        var login = JsonSerializer.Deserialize("""{"email":"a@b.test","password":"pw","twoFactorCode":"123456"}""", typeof(PasswordLoginRequest), SourceGenerated);
        Assert.Equal("a@b.test", Assert.IsType<PasswordLoginRequest>(login).Email);

        var confirm = JsonSerializer.Deserialize("""{"password":"pw"}""", typeof(ConfirmIdentityRequest), SourceGenerated);
        Assert.Equal("pw", Assert.IsType<ConfirmIdentityRequest>(confirm).Password);
    }

    public static TheoryData<string> EntryPoints => new()
    {
        "AddAuthEndpoints",
        "AddAuthEndpointsIdentity",
        "AddPasswordEndpoints",
        "AddAccountManagementEndpoints",
        "AddAccountAbuseRateLimiting",
        "AddReAuthScheme",
    };

    // Appended after the resolvers already there: an app that serializes with reflection is unchanged, and calling more
    // than one Add… method adds it once.
    [Theory]
    [MemberData(nameof(EntryPoints))]
    public void Each_entry_point_appends_the_resolver_once_after_reflection(string entryPoint)
    {
        var services = new ServiceCollection();
        Add(services, entryPoint);
        Add(services, entryPoint);
        services.AddAccountAbuseRateLimiting();

        using var provider = services.BuildServiceProvider();
        var chain = provider.GetRequiredService<IOptions<HttpJsonOptions>>().Value.SerializerOptions.TypeInfoResolverChain;

        Assert.Single(chain, resolver => ReferenceEquals(resolver, AuthEndpointsJson.TypeInfoResolver));
        Assert.True(
            chain.ToList().FindIndex(resolver => resolver is DefaultJsonTypeInfoResolver)
                < chain.ToList().FindIndex(resolver => ReferenceEquals(resolver, AuthEndpointsJson.TypeInfoResolver)),
            "The source-generated resolver must come after the reflection resolver.");
    }

    private static void Add(IServiceCollection services, string entryPoint)
    {
        switch (entryPoint)
        {
            case "AddAuthEndpoints":
                services.AddAuthEndpoints<TestAppUser, string>().AddPassword();
                break;
            case "AddAuthEndpointsIdentity":
                services.AddAuthEndpointsIdentity<TestAppUser>();
                break;
            case "AddPasswordEndpoints":
                services.AddPasswordEndpoints();
                break;
            case "AddAccountManagementEndpoints":
                services.AddAccountManagementEndpoints();
                break;
            case "AddAccountAbuseRateLimiting":
                services.AddAccountAbuseRateLimiting();
                break;
            case "AddReAuthScheme":
                services.AddReAuthScheme();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(entryPoint), entryPoint, null);
        }
    }
}
