<script setup lang="ts">
const { methods } = useLandingDemo()

const lines = computed(() => {
  const { password, passkeys, email, jwt } = methods.value
  const calls = [
    ...(password ? ['    .AddPassword()'] : []),
    ...(passkeys ? ['    .AddPasskeys(p => p.ServerDomain = "example.com")'] : []),
    ...(email ? ['    .AddEmailCode()'] : []),
    ...(jwt
      ? [
          '    .AddJwt(jwt =>',
          '    {',
          '        jwt.Issuer = "https://example.com";',
          '        jwt.Audience = "https://example.com";',
          '        jwt.SigningOptions.SymmetricKey = builder.Configuration["Jwt:Key"];',
          '    })'
        ]
      : [])
  ]
  calls[calls.length - 1] += ';'

  return [
    'builder.Services.AddAuthEndpoints<AppUser>()',
    '    .AddEntityFrameworkStores<AppDbContext>()',
    ...calls,
    '',
    'var app = builder.Build();',
    '',
    'app.UseAuthEndpoints();',
    'app.MapAuthEndpoints<AppUser>("/auth",',
    `    AuthEndpointsSession.${jwt ? 'Jwt' : 'Cookie'});`
  ]
})
</script>

<template>
  <section class="lp lp-wall">
    <div class="lp-split start">
      <div>
        <h2>Put it behind your form</h2>
        <p class="lp-lead">
          The guide goes from an empty project to a signed-in user on SQLite, using curl.
        </p>
        <p class="lp-lead go">
          <NuxtLink
            to="/getting-started/quick-start"
            class="lp-go"
          >
            Open quick start
          </NuxtLink>
          <NuxtLink
            to="/getting-started/choose-a-sign-in-stack"
            class="lp-link"
          >
            Choose your sign-in setup
          </NuxtLink>
        </p>
        <p class="lp-lead">
          Needs .NET 10. Free and MIT licensed, with 40k+ NuGet downloads.
        </p>
      </div>
      <div class="code">
        <LandingCode :lines="['dotnet add package AuthEndpoints.EntityFrameworkCore']" />
        <LandingCode :lines="lines" />
      </div>
    </div>
  </section>
</template>

<style scoped>
.start { align-items: end }
.go { display: flex; flex-wrap: wrap; align-items: center; gap: 14px 26px; margin-block: 28px }
.code { display: grid; gap: 10px }
</style>
