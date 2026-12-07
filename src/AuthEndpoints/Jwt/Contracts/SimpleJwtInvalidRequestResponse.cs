using System.Text.Json.Serialization;

namespace AuthEndpoints.Jwt;

/// <summary>The 400 body for a sign-in request without an email or password.</summary>
internal sealed record SimpleJwtInvalidRequestResponse(
    [property: JsonPropertyName("error")] string Error,
    [property: JsonPropertyName("error_description")] string ErrorDescription)
{
    public static SimpleJwtInvalidRequestResponse MissingCredentials { get; } = new(
        "invalid_request",
        "The request is missing a required body username or password");
}

/// <summary>The refresh response when the refresh token travels in a cookie: only the access token.</summary>
internal sealed record SimpleJwtAccessTokenResponse(string AccessToken);
