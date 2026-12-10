<script setup lang="ts">
interface Item {
  label: string
  to: string
}

const groups: { title: string, description: string, icon: string, items: Item[] }[] = [
  {
    title: 'Sign-in methods',
    description: 'Offer one, or let users pick.',
    icon: 'i-lucide-log-in',
    items: [
      { label: 'Email and password', to: '/guides/registration' },
      { label: 'Passkeys (WebAuthn)', to: '/guides/registration#register-with-a-passkey' },
      { label: 'Emailed one-time code', to: '/guides/email-code' },
      { label: 'GitHub and Google', to: '/guides/sign-in#sign-in-with-github-or-google' }
    ]
  },
  {
    title: 'Sessions',
    description: 'Browser, mobile, or API clients.',
    icon: 'i-lucide-key-round',
    items: [
      { label: 'Cookie for browser apps', to: '/guides/sign-in#sign-in-with-a-password-and-a-cookie' },
      { label: 'Identity bearer tokens for mobile', to: '/guides/sign-in#sign-in-with-a-password-and-identity-bearer-tokens' },
      { label: 'JWT with a rotating refresh cookie', to: '/guides/sign-in#sign-in-with-a-password-and-a-jwt' },
      { label: 'List and revoke signed-in sessions', to: '/guides/active-sessions' }
    ]
  },
  {
    title: 'Account management',
    description: 'The screens every app needs next.',
    icon: 'i-lucide-user-cog',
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
    description: 'The parts hand-written endpoints miss.',
    icon: 'i-lucide-shield-check',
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
  <UPageSection
    id="what-authendpoints-can-do"
    class="scroll-mt-24 dark:bg-zinc-950"
    :ui="{ container: 'py-16 sm:py-20 lg:py-24' }"
  >
    <template #title>
      What you get
    </template>

    <template #description>
      Every item links to the guide that shows the client side.
    </template>

    <template #body>
      <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <UPageCard
          v-for="group in groups"
          :key="group.title"
          variant="subtle"
          :icon="group.icon"
          :title="group.title"
          :description="group.description"
          :ui="{ leadingIcon: 'text-primary' }"
        >
          <ul class="space-y-1.5 text-sm">
            <li
              v-for="item in group.items"
              :key="item.label"
            >
              <NuxtLink
                :to="item.to"
                class="group inline-flex items-start gap-1.5 text-toned hover:text-primary"
              >
                <UIcon
                  name="i-lucide-chevron-right"
                  class="mt-0.5 size-4 shrink-0 text-dimmed group-hover:text-primary"
                  aria-hidden="true"
                />
                {{ item.label }}
              </NuxtLink>
            </li>
          </ul>
        </UPageCard>
      </div>
    </template>
  </UPageSection>
</template>
