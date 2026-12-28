# AuthEndpoints.EntityFrameworkCore

EF Core storage for [AuthEndpoints](https://www.nuget.org/packages/AuthEndpoints). It registers the ASP.NET Core Identity EF stores and the AuthEndpoints stores for email codes, refresh tokens and active sessions, all in your `DbContext`.

```cs
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite("Data Source=app.db"));
builder.Services.AddAuthEndpoints<AppUser>()
    .AddEntityFrameworkStores<AppDbContext>()
    .AddPassword()
    .AddEmailCode();
```

Map the AuthEndpoints tables you use in `OnModelCreating`:

```cs
protected override void OnModelCreating(ModelBuilder builder)
{
    base.OnModelCreating(builder);
    builder.UseEmailCodes();        // email code
    builder.UseRefreshToken();      // JWT
    builder.UseActiveSessions();    // active sessions, after UseRefreshToken
}
```

For Native AOT, give the key type to `AddAuthEndpoints`. `AddEntityFrameworkStores` then registers `UserOnlyStore<AppUser, AppDbContext, Guid>` (or `UserStore` and `RoleStore` with roles) itself, instead of Identity's `AddEntityFrameworkStores`, which closes the store types by reflection:

```cs
builder.Services.AddAuthEndpoints<AppUser, Guid>()                        // or <AppUser, IdentityRole<Guid>, Guid> with roles
    .AddEntityFrameworkStores<AppDbContext>();
```

To use other storage, skip this package and register your own `IUserStore<TUser>`, `IEmailCodeStore`, `IRefreshTokenStore` and `IActiveSessionStore`.

Docs: https://authendpoints.harten.id
