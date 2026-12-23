using AuthEndpoints.Jwt;
using Microsoft.AspNetCore.Http;

namespace AuthEndpoints.Tests;

public class RefreshTokenCookieWriterTests
{
    [Fact]
    public void Write_WhenTokenIsEmpty_Throws()
    {
        var context = new DefaultHttpContext();
        var token = new RefreshToken
        {
            TokenHash = "hash",
            FamilyId = "family",
            SecurityStamp = "stamp",
            UserId = "user",
            Token = ""
        };

        Assert.Throws<InvalidOperationException>(
            () => new RefreshTokenCookieWriter().Write(context, token));
    }

    [Fact]
    public void Write_OverHttps_SetsSecureHttpOnlyStrictCookie()
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";
        var token = new RefreshToken
        {
            TokenHash = "hash",
            FamilyId = "family",
            SecurityStamp = "stamp",
            UserId = "user",
            Token = "abc",
            ExpiresAt = DateTime.UtcNow.AddDays(7)
        };

        new RefreshTokenCookieWriter().Write(context, token);

        var header = context.Response.Headers.SetCookie.ToString();
        Assert.Contains(RefreshTokenCookieWriter.CookieName + "=abc", header);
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
        var token = new RefreshToken
        {
            TokenHash = "hash",
            FamilyId = "family",
            SecurityStamp = "stamp",
            UserId = "user",
            Token = "abc",
            ExpiresAt = DateTime.UtcNow.AddDays(7)
        };

        new RefreshTokenCookieWriter().Write(context, token);

        var header = context.Response.Headers.SetCookie.ToString();
        Assert.Contains(RefreshTokenCookieWriter.CookieName + "=abc", header);
        Assert.Contains("httponly", header, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secure", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", header, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Delete_ExpiresCookie()
    {
        var context = new DefaultHttpContext();
        var token = new RefreshToken
        {
            TokenHash = "hash",
            FamilyId = "family",
            SecurityStamp = "stamp",
            UserId = "user",
            Token = "abc",
            ExpiresAt = DateTime.UtcNow.AddDays(7)
        };

        var writer = new RefreshTokenCookieWriter();
        writer.Write(context, token);
        writer.Delete(context);

        var header = context.Response.Headers.SetCookie.ToString();

        Assert.DoesNotContain(RefreshTokenCookieWriter.CookieName + "=abc", header);
        Assert.Contains("1970", header);
    }

    [Fact]
    public void CustomOptions_OverridesDefaults()
    {
        var context = new DefaultHttpContext();
        var token = new RefreshToken
        {
            TokenHash = "hash",
            FamilyId = "family",
            SecurityStamp = "stamp",
            UserId = "user",
            Token = "abc",
            ExpiresAt = DateTime.UtcNow.AddDays(7)
        };

        var options = new CookieOptions
        {
            HttpOnly = false,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/auth"
        };
        var writer = new RefreshTokenCookieWriter();
        writer.Write(context, token, options);

        var header = context.Response.Headers.SetCookie.ToString();
        Assert.DoesNotContain("httponly", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", header, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("samesite=strict", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", header, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/auth", header, StringComparison.OrdinalIgnoreCase);
    }
}
