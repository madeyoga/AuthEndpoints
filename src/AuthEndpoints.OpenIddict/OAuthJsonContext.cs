using System.Text.Json.Serialization;

namespace AuthEndpoints.OpenIddict;

/// <summary>
/// Source-generated metadata for the JSON this package writes itself: claim values, grant properties, and the protocol
/// documents it returns (errors, client registration, protected resource metadata). Default options; every protocol
/// property name is set with <see cref="JsonPropertyNameAttribute"/>, so the output does not depend on the host.
/// </summary>
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(OAuthProtocolError))]
[JsonSerializable(typeof(RegisterClientResponse))]
[JsonSerializable(typeof(ProtectedResourceMetadata))]
internal sealed partial class OAuthJsonContext : JsonSerializerContext;
