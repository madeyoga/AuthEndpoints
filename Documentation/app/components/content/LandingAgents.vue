<script setup lang="ts">
// Steps condense /guides/mcp-server-oauth#how-the-connection-works. The snippet is the
// /modules/openiddict recipe with an MCP audience and scope.
const steps = [
  'The person pastes your MCP URL into their AI assistant.',
  'They sign in on your page, with any method you offer.',
  'Your consent page names the assistant and the scopes it asks for.',
  'Each call runs as that person, narrowed to the scopes they approved. They can disconnect it at any time.'
]

const lines = [
  'builder.Services.AddOAuthServer<AppUser>(options =>',
  '{',
  '    options.Issuer = new Uri("https://auth.example.com/");',
  '    options.Audience = "https://app.example.com/mcp";',
  '    options.Scopes.Add("mcp");',
  '    options.LoginUrl = "https://app.example.com/sign-in";',
  '    options.ConsentUrl = "https://app.example.com/oauth/consent";',
  '    options.Certificates.Path = "/var/lib/myapp/oauth-keys";',
  '}).AddEntityFrameworkStores<AppDbContext>();',
  '',
  'app.MapOAuthServer();'
]
</script>

<template>
  <section
    id="ai-agents"
    class="lp"
  >
    <div class="lp-split">
      <div>
        <h2>Let AI agents act for your users</h2>
        <p class="lp-lead">
          Add the AuthEndpoints.OpenIddict package and your app signs in MCP clients, CLIs, and other apps as the person who approved them.
        </p>
        <ol>
          <li
            v-for="step in steps"
            :key="step"
          >
            {{ step }}
          </li>
        </ol>
      </div>
      <div>
        <LandingCode :lines="lines" />
        <p class="lp-lead">
          Password, two-factor, passkey, and session changes stay person-only: an agent’s token gets <code>403</code> there. See <NuxtLink
            to="/modules/callers"
            class="lp-link"
          >people and agents</NuxtLink>.
        </p>
        <p class="lp-lead">
          It uses authorization code with PKCE, rotating refresh tokens, protected resource metadata (RFC 9728), resource indicators (RFC 8707), client ID metadata documents and dynamic client registration. OpenID Connect is opt-in.
        </p>
        <p class="lp-lead more">
          <NuxtLink
            to="/guides/mcp-server-oauth"
            class="lp-link"
          >
            Expose an MCP server
          </NuxtLink>
          <NuxtLink
            to="/modules/openiddict"
            class="lp-link"
          >
            OAuth server reference
          </NuxtLink>
        </p>
      </div>
    </div>
  </section>
</template>

<style scoped>
ol { max-width: 33em; margin-top: 30px }
li { padding: 12px 0; border-top: 1px solid var(--lp-line) }
.more { display: flex; flex-wrap: wrap; gap: 6px 26px }
</style>
