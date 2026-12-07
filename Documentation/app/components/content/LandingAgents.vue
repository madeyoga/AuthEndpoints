<script setup lang="ts">
// Steps condense /guides/mcp-server-oauth#how-the-connection-works. The snippet is the
// /modules/openiddict recipe with an MCP audience and scope.
const steps = [
  'The person pastes your MCP URL into their AI assistant.',
  'They sign in on your page, with any method you offer.',
  'Your consent page names the assistant and the scopes it asks for.',
  'Each call runs as that person, narrowed to the scopes they approved. They can disconnect it at any time.'
]

const standards = [
  'Authorization code + PKCE',
  'Rotating refresh tokens',
  'Protected resource metadata (RFC 9728)',
  'Resource indicators (RFC 8707)',
  'Client ID metadata documents',
  'Dynamic client registration',
  'OpenID Connect, opt-in'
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

function parts(line: string): { text: string, string: boolean }[] {
  return line.split(/("[^"]*")/).filter(Boolean).map(text => ({ text, string: text.startsWith('"') }))
}
</script>

<template>
  <UPageSection
    id="ai-agents"
    class="scroll-mt-24 dark:bg-zinc-950"
    :ui="{ container: 'py-16 sm:py-20 lg:py-24', headline: 'flex justify-center', description: 'mx-auto max-w-2xl text-pretty' }"
  >
    <template #headline>
      <span class="inline-flex items-center gap-1.5 rounded-full bg-primary/10 px-3 py-1 text-sm font-medium text-primary ring ring-primary/30">
        <UIcon
          name="i-lucide-bot"
          class="size-4"
          aria-hidden="true"
        />
        AuthEndpoints.OpenIddict
      </span>
    </template>

    <template #title>
      Let AI agents act for your users
    </template>

    <template #description>
      Add the OAuth server package and your app signs in MCP clients, CLIs, and other apps as the person who approved them, with only the scopes that person granted.
    </template>

    <template #body>
      <div class="mx-auto grid w-full max-w-6xl grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)]">
        <div class="min-w-0">
          <ol class="space-y-4">
            <li
              v-for="(step, index) in steps"
              :key="step"
              class="flex gap-3"
            >
              <span
                class="flex size-7 shrink-0 items-center justify-center rounded-full bg-primary/15 text-sm font-semibold text-primary"
                aria-hidden="true"
              >{{ index + 1 }}</span>
              <span class="pt-0.5 text-pretty text-toned">{{ step }}</span>
            </li>
          </ol>

          <p class="mt-6 text-sm text-pretty text-muted">
            Password, two-factor, passkey, and session changes stay person-only: an agent's token gets <code class="font-mono">403</code> there.
            <NuxtLink
              to="/modules/callers"
              class="font-medium text-primary hover:underline"
            >People and agents</NuxtLink>
          </p>

          <ul
            class="mt-6 flex flex-wrap gap-2"
            aria-label="Standards"
          >
            <li
              v-for="item in standards"
              :key="item"
              class="rounded-full bg-elevated/60 px-2.5 py-1 text-xs text-toned ring ring-default"
            >
              {{ item }}
            </li>
          </ul>

          <div class="mt-8 flex flex-wrap gap-3">
            <UButton
              to="/guides/mcp-server-oauth"
              trailing-icon="i-lucide-arrow-right"
            >
              Expose an MCP server
            </UButton>
            <UButton
              to="/modules/openiddict"
              color="neutral"
              variant="outline"
            >
              OAuth server reference
            </UButton>
          </div>
        </div>

        <div class="min-w-0">
          <p class="mb-2 text-sm font-semibold text-primary">
            Program.cs
          </p>
          <UPageCard
            variant="subtle"
            :ui="{ root: 'w-full min-w-0 overflow-hidden', container: 'w-full min-w-0 p-0 sm:p-0' }"
          >
            <div class="max-w-full min-w-0 overflow-x-auto">
              <pre class="w-max min-w-full px-4 py-3 font-mono text-[13px] leading-6 text-toned sm:text-sm"><code><template
                v-for="(line, index) in lines"
                :key="index"
              ><span
                v-for="(part, partIndex) in parts(line)"
                :key="partIndex"
                :class="part.string ? 'text-primary' : undefined"
              >{{ part.text }}</span>{{ '\n' }}</template></code></pre>
            </div>
          </UPageCard>
          <p class="mt-3 text-sm text-muted">
            One registration call and one map call, the same shape as <code class="font-mono">AddAuthEndpoints</code>.
          </p>
        </div>
      </div>
    </template>
  </UPageSection>
</template>
