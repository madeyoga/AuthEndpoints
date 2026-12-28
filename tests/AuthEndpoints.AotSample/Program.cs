using AotSample;
using AuthEndpoints;
using AuthEndpoints.External.OAuth;
using AuthEndpoints.OAuth.GitHub;
using AuthEndpoints.OAuth.Google;
using AuthEndpoints.OpenIddict;
using AuthEndpoints.Sessions;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

// Every AuthEndpoints package and route group, set up the way the docs show, so the Native AOT compiler sees all of it.
// Keys are given at compile time (AddAuthEndpoints<TUser, TRole, TKey>, AddOAuthServer<TUser, TKey>), as Native AOT needs.
var builder = WebApplication.CreateSlimBuilder(args);

builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite("Data Source=aot-sample.db"));

builder.Services.AddAuthEndpoints<AppUser, IdentityRole<Guid>, Guid>()
    .AddEntityFrameworkStores<AppDbContext>()
    .AddPassword()
    .AddPasskeys()
    .AddEmailCode()
    .AddIdentityBearer()
    .AddJwt(options => options.SigningOptions.SymmetricKey = builder.Configuration["Jwt:Key"]
        ?? "AotSample_Only_Jwt_SigningKey_32_characters!");

builder.Services.AddExternalAuthEndpoints<AppUser>()
    .AddGitHub(options =>
    {
        options.ClientId = "aot-sample";
        options.ClientSecret = "aot-sample";
    })
    .AddGoogle(options =>
    {
        options.ClientId = "aot-sample";
        options.ClientSecret = "aot-sample";
    });

builder.Services.AddActiveSessions<AppUser>();

builder.Services.AddOAuthServer<AppUser, Guid>(options =>
{
    options.Issuer = new Uri("https://localhost/");
    options.Audience = "https://localhost/api";
    options.LoginUrl = "/login";
    options.ConsentUrl = "/consent";
    options.Certificates.UseEphemeralKeys = true;
    options.DynamicRegistration.Enabled = true;
    options.ProtectedResource.Enabled = true;
}).AddEntityFrameworkStores<AppDbContext>();

var app = builder.Build();

app.UseAuthEndpoints();

app.MapAuthEndpoints<AppUser>("/auth", AuthEndpointsSession.Cookie);
app.MapGroup("/app").MapSignInEndpoints<AppUser>(AuthEndpointsSession.Jwt);
app.MapGroup("/bearer").MapSignInEndpoints<AppUser>(AuthEndpointsSession.IdentityBearer);
app.MapGroup("/auth/external").MapExternalAuthEndpoints<AppUser>();
app.MapGroup("/auth/external").MapExternalAccountEndpoints<AppUser>();
app.MapGroup("/auth").MapActiveSessionEndpoints<AppUser>();
app.MapOAuthServer();
app.MapOAuthConsentEndpoints();
app.MapOAuthDeveloperAppEndpoints();
app.MapOAuthConnectedAppEndpoints();

app.Run();
