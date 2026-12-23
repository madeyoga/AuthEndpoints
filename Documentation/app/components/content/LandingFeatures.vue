<script setup lang="ts">
interface Item {
  label: string
  to: string
}

const groups: { title: string, items: Item[] }[] = [
  {
    title: 'Sign-in methods',
    items: [
      { label: 'Email and password', to: '/guides/registration' },
      { label: 'Passkeys (WebAuthn)', to: '/guides/registration#register-with-a-passkey' },
      { label: 'Emailed one-time code', to: '/guides/email-code' },
      { label: 'GitHub and Google', to: '/guides/sign-in#sign-in-with-github-or-google' }
    ]
  },
  {
    title: 'Sessions',
    items: [
      { label: 'Cookie for browser apps', to: '/guides/sign-in#sign-in-with-a-password-and-a-cookie' },
      { label: 'Identity bearer tokens for mobile', to: '/guides/sign-in#sign-in-with-a-password-and-identity-bearer-tokens' },
      { label: 'JWT with a rotating refresh cookie', to: '/guides/sign-in#sign-in-with-a-password-and-a-jwt' },
      { label: 'List and revoke signed-in sessions', to: '/guides/active-sessions' }
    ]
  },
  {
    title: 'Account management',
    items: [
      { label: 'Two-factor authentication', to: '/guides/two-factor' },
      { label: 'Password reset', to: '/guides/reset-password' },
      { label: 'Email change and account info', to: '/guides/manage-account' },
      { label: 'Manage passkeys', to: '/guides/manage-passkeys' },
      { label: 'Link GitHub or Google', to: '/guides/link-external-accounts' }
    ]
  },
  {
    title: 'Built for production',
    items: [
      { label: 'Step-up before sensitive changes', to: '/guides/step-up' },
      { label: 'CSRF checks and rate limits', to: '/concepts/security-model' },
      { label: 'Responses that never reveal an account', to: '/concepts/security-model#responses-do-not-reveal-which-accounts-exist' },
      { label: 'Map only the routes you need', to: '/modules/composition' }
    ]
  }
]
</script>

<template>
  <section
    id="what-authendpoints-can-do"
    class="lp lp-band"
  >
    <h2>What you get</h2>
    <p class="lp-lead">
      Every item links to the guide that shows the client side.
    </p>
    <div class="groups">
      <div
        v-for="group in groups"
        :key="group.title"
      >
        <h3>{{ group.title }}</h3>
        <ul>
          <li
            v-for="item in group.items"
            :key="item.label"
          >
            <NuxtLink :to="item.to">
              {{ item.label }}
            </NuxtLink>
          </li>
        </ul>
      </div>
    </div>
  </section>
</template>

<style scoped>
.groups { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 250px), 1fr)); gap: 34px 40px; margin-top: 44px }
h3 { margin-bottom: 10px }
a { display: inline-block; padding: 5px 0; color: var(--lp-soft) }
a:hover { color: var(--lp-ink); text-decoration: underline; text-underline-offset: 0.2em }
</style>
