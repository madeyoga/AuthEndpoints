using AuthEndpoints.Jwt;
using Microsoft.AspNetCore.Http;

namespace AuthEndpoints.Tests;

public class RefreshTokenCookieWriterTests
{
    private static readonly DateTime ExpiresAt = new(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Write_WhenTokenIsMissing_Throws(string? value)
    {
        var context = new DefaultHttpContext();

        Assert.Throws<InvalidOperationException>(
            () => new RefreshTokenCookieWriter().Write(context, Token(value)));
        Assert.Equal(0, context.Response.Headers.SetCookie.Count);
    }

    [Fact]
    public void Write_OverHttps_SetsSecureHttpOnlyStrictCookie()
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";

        new RefreshTokenCookieWriter().Write(context, Token());

        var header = SetCookie(context);
        Assert.Contains(RefreshTokenCookieWriter.CookieName + "=abc", header, StringComparison.Ordinal);
        Assert.Contains("httponly", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", header, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Write_OverHttp_OmitsSecure()
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = "http";

        new RefreshTokenCookieWriter().Write(context, Token());

        var header = SetCookie(context);
        Assert.Contains(RefreshTokenCookieWriter.CookieName + "=abc", header, StringComparison.Ordinal);
        Assert.Contains("httponly", header, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secure", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", header, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Write_WithDefaultOptions_ExpiresWithTheToken()
    {
        var context = new DefaultHttpContext();

        new RefreshTokenCookieWriter().Write(context, Token());

        Assert.Contains("expires=" + ExpiresAt.ToString("R"), SetCookie(context), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Write_WithCustomOptions_OverridesDefaults()
    {
        var context = new DefaultHttpContext();
        var options = new CookieOptions
        {
            HttpOnly = false,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/auth"
        };

        new RefreshTokenCookieWriter().Write(context, Token(), options);

        var header = SetCookie(context);
        Assert.DoesNotContain("httponly", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", header, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("samesite=strict", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/auth", header, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Delete_ExpiresCookieWithMatchingAttributes()
    {
        var context = new DefaultHttpContext();
        var writer = new RefreshTokenCookieWriter();
        writer.Write(context, Token());

        writer.Delete(context);

        var header = SetCookie(context);
        Assert.DoesNotContain(RefreshTokenCookieWriter.CookieName + "=abc", header, StringComparison.Ordinal);
        Assert.Contains(RefreshTokenCookieWriter.CookieName + "=", header, StringComparison.Ordinal);
        Assert.Contains("expires=Thu, 01 Jan 1970", header, StringComparison.OrdinalIgnoreCase);
        // A browser removes the cookie only when path and SameSite match the ones it was written with.
        Assert.Contains("path=/", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", header, StringComparison.OrdinalIgnoreCase);
    }

    private static RefreshToken Token(string? value = "abc") => new()
    {
        TokenHash = "hash",
        FamilyId = "family",
        SecurityStamp = "stamp",
        UserId = "user",
        Token = value,
        ExpiresAt = ExpiresAt
    };

    private static string SetCookie(HttpContext context) => context.Response.Headers.SetCookie.ToString();
}
