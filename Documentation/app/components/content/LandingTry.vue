<script setup lang="ts">
const { signIn } = useLandingDemo()

const labels: Record<SignInMethod, string> = { password: 'Password', passkey: 'Passkey', code: 'Emailed code' }

const outcomes: Record<SignInMethod, Partial<Record<SignInOutcome, string>>> = {
  password: { right: 'Right password', wrong: 'Wrong password', unknown: 'Unknown email', two: '2FA is on', many: 'Too many tries' },
  passkey: { right: 'Known passkey', wrong: 'Unknown passkey', many: 'Too many tries' },
  code: { right: 'Right code', wrong: 'Wrong code', unknown: 'Unknown email', many: 'Too many tries' }
}

const titles: Record<SignInMethod, string> = { password: 'Sign in', passkey: 'Sign in with a passkey', code: 'Enter your code' }
const refusals: Record<SignInMethod, string> = {
  password: 'That email and password don’t match.',
  passkey: 'That passkey didn’t work.',
  code: 'That code is wrong or has expired.'
}

const method = computed(() => signIn.value.method)
const outcome = computed(() => signIn.value.outcome)
const email = computed(() => outcome.value === 'unknown' ? 'nobody@example.com' : 'ada@example.com')
const code = computed(() => outcome.value === 'right' ? '481203' : '481230')

const methodOptions = computed(() => Object.entries(labels).map(([id, label]) => ({ id, label, on: id === method.value })))
const outcomeOptions = computed(() => Object.entries(outcomes[method.value]).map(([id, label]) => ({ id, label, on: id === outcome.value })))

// Status codes and bodies are from /modules/errors, for a cookie session.
const before = computed(() => ({
  password: null,
  passkey: { path: '/auth/passkeys/requestOptions', reply: 'WebAuthn options' },
  code: { path: '/auth/emailCode/send', reply: '{ "expiresInSeconds": 600, "resendAfterSeconds": 60 }' }
})[method.value])

const request = computed(() => ({
  password: { path: '/auth/login', body: `{ "email": "${email.value}", "password": "…" }` },
  passkey: { path: '/auth/passkeys/login', body: '{ "credentialJson": "…" }' },
  code: { path: '/auth/emailCode/verify', body: `{ "email": "${email.value}", "code": "${code.value}" }` }
})[method.value])

const response = computed(() => {
  switch (outcome.value) {
    case 'right': return { status: 200, body: 'Set-Cookie: .AspNetCore.Identity.Application=…; HttpOnly' }
    case 'many': return { status: 429, body: 'Empty body. Try again shortly.' }
    case 'two': return { status: 401, body: problem('RequiresTwoFactor', 'Two-factor authentication is required.') }
    default: return { status: 401, body: problem('Unauthorized', method.value === 'code' ? 'Invalid or expired code.' : 'Invalid credentials.') }
  }
})

function problem(title: string, detail: string) {
  return `{\n  "title": "${title}",\n  "detail": "${detail}"\n}`
}

function pickMethod(id: string) {
  const next = id as SignInMethod
  signIn.value = { method: next, outcome: outcome.value in outcomes[next] ? outcome.value : 'wrong' }
}

function pickOutcome(id: string) {
  signIn.value = { method: method.value, outcome: id as SignInOutcome }
}
</script>

<template>
  <section
    id="try-it"
    class="lp lp-wall try"
  >
    <div
      class="lp-form"
      role="group"
      aria-label="Sample sign-in form"
    >
      <h3>{{ titles[method] }}</h3>
      <p v-if="method === 'passkey'">
        Use your fingerprint, face or device PIN.
      </p>
      <label v-else>Email<input
        :value="email"
        readonly
      ></label>
      <label v-if="method === 'password'">Password<input
        value="•••••••••••••"
        readonly
      ></label>
      <label v-if="method === 'code'">Code we emailed you<input
        :value="code"
        readonly
      ></label>
      <button
        type="button"
        class="main"
        @click="pickOutcome(outcome === 'right' ? 'wrong' : 'right')"
      >
        {{ method === 'passkey' ? 'Use a passkey' : 'Sign in' }}
      </button>
      <p
        v-if="outcome === 'right'"
        class="msg ok"
      >
        You’re signed in.
      </p>
      <label v-else-if="outcome === 'two'">Code from your authenticator app<input
        placeholder="6 digits"
        readonly
      ></label>
      <p
        v-else
        class="msg bad"
      >
        {{ outcome === 'many' ? 'Too many tries. Wait a moment.' : refusals[method] }}
      </p>
    </div>

    <div class="side">
      <LandingPick
        label="Sign-in method"
        :options="methodOptions"
        @pick="pickMethod"
      />
      <LandingPick
        label="What happens"
        :options="outcomeOptions"
        @pick="pickOutcome"
      />
      <div
        class="lp-code wire"
        role="status"
      >
        <template v-if="before">
          <code>POST {{ before.path }}</code>
          <code class="gap"><b class="lp-yes">200</b> {{ before.reply }}</code>
        </template>
        <code>POST {{ request.path }}</code>
        <code class="gap">{{ request.body }}</code>
        <code><b :class="response.status === 200 ? 'lp-yes' : 'lp-no'">{{ response.status }}</b> {{ response.body }}</code>
      </div>
    </div>

    <div class="say">
      <h2>Try a wrong password, then an unknown email</h2>
      <p class="lp-lead">
        The answer is the same, so nobody can use your form to find out who has an account. This is a scripted sample with a cookie session.
      </p>
    </div>
  </section>
</template>

<style scoped>
.try { display: grid; grid-template-columns: 400px minmax(0, 1fr); gap: 34px clamp(30px, 6vw, 110px); padding-block: clamp(50px, 8vh, 100px) }
.lp-form { min-height: 418px }
.side { display: flex; flex-direction: column; gap: 22px }
.wire { flex: 1; min-height: 268px; overflow-wrap: anywhere; white-space: pre-wrap }
.wire code { display: block }
.wire .gap { margin-bottom: 1.6em }
.say { grid-column: 1 / -1; margin-top: 20px }

@media (max-width: 1000px) {
  .try { grid-template-columns: minmax(0, 1fr) }
  .lp-form { min-height: 0 }
  .wire { flex: none; min-height: 290px }
}
</style>
