<script setup lang="ts">
type TokenKind = 'text' | 'string' | 'comment'

interface Token {
  text: string
  kind: TokenKind
}

interface Route {
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE'
  path: string
  // Added by this tab's builder call, compared with the cookie password setup.
  added?: boolean
}

interface Setup {
  id: string
  label: string
  icon: string
  // Lines that go between AddEntityFrameworkStores and the end of the builder chain.
  builder: string[]
  session: 'Cookie' | 'Jwt'
  // A few routes to show. The full sets are the AuthEndpointsBuilderRouteTests snapshots
  // (tests/AuthEndpoints.Tests/PublicApi/*.verified.txt); total is the route count there.
  // DocumentationContractTests checks it against the snapshot named in the comment after total.
  routes: Route[]
  total: number
  note: string
  to: string
}

const setups: Setup[] = [
  {
    id: 'cookie',
    label: 'Password + cookie',
    icon: 'i-lucide-cookie',
    builder: ['    .AddPassword();'],
    session: 'Cookie',
    routes: [
      { method: 'POST', path: '/auth/register' },
      { method: 'POST', path: '/auth/login' },
      { method: 'POST', path: '/auth/logout' },
      { method: 'GET', path: '/auth/csrfToken' },
      { method: 'GET', path: '/auth/confirmEmail' },
      { method: 'POST', path: '/auth/forgotPassword' },
      { method: 'POST', path: '/auth/resetPassword' },
      { method: 'POST', path: '/auth/manage/2fa' }
    ],
    total: 18, // Cookie_Password
    note: 'An application cookie. Logout and account changes need a CSRF token.',
    to: '/guides/sign-in#sign-in-with-a-password-and-a-cookie'
  },
  {
    id: 'jwt',
    label: 'JWT',
    icon: 'i-lucide-key-square',
    builder: [
      '    .AddPassword()',
      '    .AddJwt(jwt =>',
      '    {',
      '        jwt.Issuer = "https://example.com";',
      '        jwt.Audience = "https://example.com";',
      '        jwt.SigningOptions.SymmetricKey = builder.Configuration["Jwt:Key"];',
      '    });'
    ],
    session: 'Jwt',
    routes: [
      { method: 'POST', path: '/auth/create', added: true },
      { method: 'POST', path: '/auth/refresh', added: true },
      { method: 'GET', path: '/auth/verify', added: true },
      { method: 'POST', path: '/auth/logout' },
      { method: 'POST', path: '/auth/register' },
      { method: 'GET', path: '/auth/confirmEmail' },
      { method: 'POST', path: '/auth/forgotPassword' },
      { method: 'POST', path: '/auth/manage/2fa' }
    ],
    total: 20, // Jwt_Password
    note: 'A short-lived JWT. The refresh token rotates on every refresh, and reusing an old one revokes the whole family.',
    to: '/guides/sign-in#sign-in-with-a-password-and-a-jwt'
  },
  {
    id: 'passkeys',
    label: 'Passkeys',
    icon: 'i-lucide-fingerprint',
    builder: [
      '    .AddPassword()',
      '    .AddPasskeys(p => p.ServerDomain = "example.com");'
    ],
    session: 'Cookie',
    routes: [
      { method: 'POST', path: '/auth/passkeys/register/options', added: true },
      { method: 'POST', path: '/auth/passkeys/register', added: true },
      { method: 'POST', path: '/auth/passkeys/requestOptions', added: true },
      { method: 'POST', path: '/auth/passkeys/login', added: true },
      { method: 'GET', path: '/auth/passkeys/', added: true },
      { method: 'DELETE', path: '/auth/passkeys/{id}', added: true },
      { method: 'POST', path: '/auth/login' },
      { method: 'POST', path: '/auth/logout' }
    ],
    total: 28, // Cookie_PasswordPasskeys
    note: 'Passwordless sign-up and sign-in with WebAuthn. Adding or removing a passkey asks for step-up first.',
    to: '/guides/sign-in#sign-in-with-a-passkey'
  },
  {
    id: 'email-code',
    label: 'Emailed code',
    icon: 'i-lucide-mail',
    builder: ['    .AddEmailCode();'],
    session: 'Cookie',
    routes: [
      { method: 'POST', path: '/auth/emailCode/send', added: true },
      { method: 'POST', path: '/auth/emailCode/verify', added: true },
      { method: 'POST', path: '/auth/logout' },
      { method: 'GET', path: '/auth/csrfToken' },
      { method: 'GET', path: '/auth/confirmEmail' },
      { method: 'GET', path: '/auth/manage/info' },
      { method: 'POST', path: '/auth/manage/2fa' }
    ],
    total: 17, // Cookie_EmailCodeOnly
    note: 'Sign in with a one-time code and no password. Sign-up by code stays off until you turn it on.',
    to: '/guides/email-code'
  }
]

const active = ref(setups[0]!.id)
const setup = computed(() => setups.find(s => s.id === active.value) ?? setups[0]!)

interface SnippetLine {
  text: string
  hot: boolean
}

const lines = computed<SnippetLine[]>(() => [
  { text: 'builder.Services.AddAuthEndpoints<AppUser>()', hot: false },
  { text: '    .AddEntityFrameworkStores<AppDbContext>()', hot: false },
  ...setup.value.builder.map(text => ({ text, hot: true })),
  { text: '', hot: false },
  { text: 'var app = builder.Build();', hot: false },
  { text: '', hot: false },
  { text: 'app.UseAuthEndpoints();', hot: false },
  { text: `app.MapAuthEndpoints<AppUser>("/auth", AuthEndpointsSession.${setup.value.session});`, hot: setup.value.session !== 'Cookie' }
])

const more = computed(() => setup.value.total - setup.value.routes.length)

function tokenize(source: string): Token[] {
  if (!source) {
    return [{ text: ' ', kind: 'text' }]
  }

  const tokens: Token[] = []
  const pattern = /("(?:[^"\\]|\\.)*"|\/\*[\s\S]*?\*\/)/g
  let last = 0

  for (const match of source.matchAll(pattern)) {
    const index = match.index ?? 0
    if (index > last) {
      tokens.push({ text: source.slice(last, index), kind: 'text' })
    }

    const value = match[0]
    tokens.push({
      text: value,
      kind: value.startsWith('/*') ? 'comment' : 'string'
    })
    last = index + value.length
  }

  if (last < source.length) {
    tokens.push({ text: source.slice(last), kind: 'text' })
  }

  return tokens
}

function selectByKey(event: KeyboardEvent, index: number) {
  const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0
  if (!step) {
    return
  }
  event.preventDefault()
  const next = setups[(index + step + setups.length) % setups.length]!
  active.value = next.id
  nextTick(() => document.getElementById(`setup-tab-${next.id}`)?.focus())
}
</script>

<template>
  <UPageSection
    id="mapped-for-you"
    class="scroll-mt-24 overflow-x-hidden dark:bg-zinc-950"
    :ui="{ container: 'pt-2 pb-16 sm:pt-2 sm:pb-20 lg:pt-2 lg:pb-24' }"
  >
    <div class="mx-auto w-full max-w-6xl">
      <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p class="inline-flex max-w-full items-center gap-2 overflow-x-auto rounded-md bg-elevated/60 px-3 py-1.5 font-mono text-sm text-highlighted ring ring-default">
          <span
            class="text-primary select-none"
            aria-hidden="true"
          >$</span>
          <span class="whitespace-pre">dotnet add package AuthEndpoints.EntityFrameworkCore</span>
        </p>

        <div
          role="tablist"
          aria-label="Sign-in setup"
          class="flex max-w-full gap-1 overflow-x-auto rounded-lg bg-elevated/60 p-1 ring ring-default"
        >
          <button
            v-for="(item, index) in setups"
            :id="`setup-tab-${item.id}`"
            :key="item.id"
            type="button"
            role="tab"
            :aria-selected="active === item.id"
            :tabindex="active === item.id ? 0 : -1"
            aria-controls="setup-panel"
            class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-primary motion-reduce:transition-none"
            :class="active === item.id ? 'bg-primary text-inverted shadow-sm' : 'text-muted hover:bg-accented/60 hover:text-highlighted'"
            @click="active = item.id"
            @keydown="selectByKey($event, index)"
          >
            <UIcon
              :name="item.icon"
              class="size-4"
              aria-hidden="true"
            />
            {{ item.label }}
          </button>
        </div>
      </div>

      <div
        id="setup-panel"
        role="tabpanel"
        :aria-labelledby="`setup-tab-${active}`"
        class="grid grid-cols-1 items-stretch gap-6 lg:grid-cols-[minmax(0,1.85fr)_minmax(16rem,1fr)]"
      >
        <div class="min-w-0">
          <p class="mb-2 text-sm font-semibold text-primary">
            Program.cs
          </p>
          <UPageCard
            variant="subtle"
            class="w-full min-w-0"
            :ui="{
              root: 'w-full min-w-0 overflow-hidden',
              container: 'w-full min-w-0 gap-y-0 p-0 sm:p-0'
            }"
          >
            <div class="max-w-full min-w-0 overflow-x-auto">
              <ol class="w-max min-w-full py-2 font-mono text-[13px] leading-6 sm:text-sm">
                <li
                  v-for="(line, index) in lines"
                  :key="`${active}-${index}`"
                  class="flex transition-colors duration-300 motion-reduce:transition-none"
                  :class="line.hot ? 'bg-primary/15 text-highlighted dark:bg-primary/20' : 'text-toned'"
                >
                  <span
                    class="w-11 shrink-0 py-0.5 text-right text-dimmed/80 select-none"
                    aria-hidden="true"
                  >{{ index + 1 }}</span>
                  <code class="py-0.5 ps-3 pe-4 whitespace-pre">
                    <span
                      v-for="(token, tokenIndex) in tokenize(line.text)"
                      :key="tokenIndex"
                      :class="token.kind === 'string' ? 'text-primary' : token.kind === 'comment' ? 'italic text-dimmed' : undefined"
                    >{{ token.text }}</span>
                  </code>
                </li>
              </ol>
            </div>
          </UPageCard>
          <p class="mt-3 text-sm text-pretty text-muted">
            {{ setup.note }}
            <NuxtLink
              :to="setup.to"
              class="font-medium text-primary hover:underline"
            >
              See the guide<span class="sr-only">: {{ setup.label }}</span>
            </NuxtLink>
          </p>
        </div>

        <div class="flex min-w-0 flex-col lg:h-full">
          <p
            class="mb-2 hidden text-sm select-none lg:block"
            aria-hidden="true"
          >
            &nbsp;
          </p>
          <UPageCard
            variant="subtle"
            class="w-full border-l-4 border-primary lg:min-h-0 lg:flex-1"
            :ui="{ root: 'lg:h-full', container: 'lg:h-full', wrapper: 'lg:h-full', body: 'flex-1' }"
          >
            <template #body>
              <h2 class="text-lg font-semibold text-highlighted sm:text-xl">
                Mapped for you
              </h2>
              <Transition
                mode="out-in"
                enter-active-class="transition duration-200 ease-out motion-reduce:transition-none"
                enter-from-class="opacity-0 translate-y-1"
                leave-active-class="transition duration-100 ease-in motion-reduce:transition-none"
                leave-to-class="opacity-0"
              >
                <ul
                  :key="active"
                  class="mt-4 space-y-2 font-mono text-sm"
                >
                  <li
                    v-for="route in setup.routes"
                    :key="route.method + route.path"
                    class="grid grid-cols-[3.75rem_minmax(0,1fr)] gap-x-3"
                  >
                    <span class="font-semibold tracking-wide text-primary">{{ route.method }}</span>
                    <span
                      class="truncate"
                      :class="route.added ? 'text-highlighted' : 'text-muted'"
                    >{{ route.path }}</span>
                  </li>
                  <li>
                    <NuxtLink
                      to="/modules/endpoints"
                      class="text-muted transition-colors hover:text-primary"
                    >
                      + {{ more }} more routes
                    </NuxtLink>
                  </li>
                </ul>
              </Transition>
            </template>
          </UPageCard>
        </div>
      </div>
    </div>
  </UPageSection>
</template>
