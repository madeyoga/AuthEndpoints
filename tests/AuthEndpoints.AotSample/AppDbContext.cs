using AuthEndpoints.EmailCode;
using AuthEndpoints.Jwt;
using AuthEndpoints.OpenIddict;
using AuthEndpoints.Sessions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace AotSample;

public sealed class AppUser : IdentityUser<Guid>;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options)
    : IdentityDbContext<AppUser, IdentityRole<Guid>, Guid>(options)
{
    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.UseEmailCodes();
        builder.UseRefreshToken();
        builder.UseActiveSessions();
        builder.UseAuthEndpointsOpenIddict<AppUser, Guid>();
    }
}
