using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace AuthEndpoints.Identity;

/// <summary>
/// Marks a response that carries a credential or a secret (a ReAuth token, an authenticator key, recovery codes) or
/// reveals step-up state, so no browser or proxy cache keeps it.
/// </summary>
internal static class NoStoreResponse
{
    public static void Apply(HttpContext context)
    {
        context.Response.Headers[HeaderNames.CacheControl] = "no-store";
        context.Response.Headers[HeaderNames.Pragma] = "no-cache";
    }
}
