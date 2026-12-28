<script setup lang="ts">
// 0: signed in, 1: asked to confirm, 2: confirmed.
const step = ref(0)
const form = ref<HTMLElement>()

const requests = [
  { path: '/auth/manage/2fa', status: 403, note: 'needs a fresh proof' },
  { path: '/auth/confirmIdentity', status: 200, note: 'proof lasts 5 minutes' },
  { path: '/auth/manage/2fa', status: 200, note: '2FA is on' }
]
const sent = computed(() => requests.slice(0, [0, 1, 3][step.value]))

async function advance() {
  step.value = (step.value + 1) % 3
  await nextTick()
  form.value?.querySelector('button')?.focus({ preventScroll: true })
}
</script>

<template>
  <section class="lp lp-band again">
    <div>
      <h2>Bigger changes ask who you are again</h2>
      <p class="lp-lead">
        Being signed in isn’t enough to turn on 2FA, set a password or add a passkey. The user proves it’s them once more, and that proof lasts 5 minutes.
        <NuxtLink
          to="/guides/step-up"
          class="lp-link"
        >
          Read the step-up guide
        </NuxtLink>
      </p>
      <ol aria-live="polite">
        <li v-if="!sent.length">
          Press “Turn on 2FA” to see the requests.
        </li>
        <li
          v-for="(request, index) in sent"
          :key="index"
        >
          <code>POST {{ request.path }}</code>
          <span :class="request.status === 200 ? 'yes' : 'no'">{{ request.status }}, {{ request.note }}</span>
        </li>
      </ol>
    </div>

    <div
      ref="form"
      class="lp-form"
      role="group"
      aria-label="Sample security settings"
    >
      <template v-if="step === 0">
        <h3>Security</h3>
        <p>Two-factor sign-in is off.</p>
        <button
          type="button"
          class="main"
          @click="advance"
        >
          Turn on 2FA
        </button>
      </template>
      <template v-else-if="step === 1">
        <h3>Confirm it’s you</h3>
        <p>Enter your password to turn on 2FA.</p>
        <label>Password<input
          value="•••••••••••••"
          readonly
        ></label>
        <button
          type="button"
          class="main"
          @click="advance"
        >
          Confirm
        </button>
      </template>
      <template v-else>
        <h3>Security</h3>
        <p class="msg ok">
          Two-factor sign-in is on.
        </p>
        <button
          type="button"
          class="alt"
          @click="advance"
        >
          Start over
        </button>
      </template>
    </div>
  </section>
</template>

<style scoped>
.again { display: grid; grid-template-columns: minmax(0, 1fr) 400px; gap: 40px clamp(30px, 6vw, 110px); align-items: center }
ol { min-height: 235px; margin-top: 30px }
li { display: flex; flex-wrap: wrap; gap: 6px 18px; padding: 12px 0; border-top: 1px solid var(--lp-line) }
li code { flex: 1 1 17em; font-size: 1rem }
.yes { color: var(--lp-yes) }
.no { color: var(--lp-no) }
.lp-form { min-height: 272px }

@media (max-width: 1000px) {
  .again { grid-template-columns: minmax(0, 1fr) }
  ol { min-height: 0 }
}
</style>
