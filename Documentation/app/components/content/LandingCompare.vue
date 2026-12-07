<script setup lang="ts">
// Each row is stated on /concepts/compare. "partial" means MapIdentityApi has it with a caveat.
type Support = 'yes' | 'no' | 'partial'

const rows: { feature: string, stock: Support, stockNote?: string, to: string }[] = [
  { feature: 'Logout route', stock: 'no', stockNote: 'You write it', to: '/concepts/compare#logout' },
  { feature: 'Cookie sign-in for browser apps', stock: 'partial', stockNote: 'Needs a query flag on every login', to: '/concepts/compare#jwt-opaque-bearer-tokens-and-cookies' },
  { feature: 'Passkeys', stock: 'no', to: '/concepts/compare#passkeys' },
  { feature: 'Sign in with an emailed code', stock: 'no', to: '/guides/email-code' },
  { feature: 'GitHub and Google sign-in', stock: 'no', to: '/guides/sign-in#sign-in-with-github-or-google' },
  { feature: 'JWT with rotating refresh tokens', stock: 'no', stockNote: 'Opaque Identity tokens only', to: '/concepts/compare#jwt-opaque-bearer-tokens-and-cookies' },
  { feature: 'Map only the routes you need', stock: 'no', stockNote: 'All ten routes or none', to: '/concepts/compare#choose-which-endpoints-to-map' },
  { feature: 'Step-up before sensitive changes', stock: 'no', to: '/guides/step-up' },
  { feature: 'Rate limits and CSRF checks', stock: 'no', stockNote: 'Left to your host', to: '/concepts/security-model' }
]

const icon: Record<Support, string> = {
  yes: 'i-lucide-check',
  no: 'i-lucide-x',
  partial: 'i-lucide-minus'
}
const label: Record<Support, string> = {
  yes: 'Yes',
  no: 'No',
  partial: 'Partly'
}
</script>

<template>
  <UPageSection
    id="vs-mapidentityapi"
    class="scroll-mt-24 dark:bg-zinc-950"
    :ui="{ container: 'py-16 sm:py-20 lg:py-24', description: 'mx-auto max-w-2xl text-pretty' }"
  >
    <template #title>
      Everything <code class="font-mono text-primary">MapIdentityApi</code> leaves out
    </template>

    <template #description>
      Same Identity users, same request bodies. AuthEndpoints maps the routes the built-in API does not have, and adds the protection around them.
    </template>

    <template #body>
      <div class="mx-auto w-full max-w-3xl overflow-x-auto rounded-lg ring ring-default">
        <table class="w-full table-fixed text-left text-sm">
          <thead class="bg-elevated/60 text-highlighted">
            <tr>
              <th
                scope="col"
                class="w-[40%] px-3 py-3 font-semibold sm:px-4"
              >
                <span class="sr-only">Feature</span>
              </th>
              <th
                scope="col"
                class="w-[30%] px-3 py-3 font-semibold sm:px-4"
              >
                <code class="font-mono text-xs sm:text-sm">MapIdentityApi</code>
              </th>
              <th
                scope="col"
                class="px-3 py-3 font-semibold text-primary sm:px-4"
              >
                <span class="text-xs sm:text-sm">AuthEndpoints</span>
              </th>
            </tr>
          </thead>
          <tbody class="divide-y divide-default">
            <tr
              v-for="row in rows"
              :key="row.feature"
            >
              <th
                scope="row"
                class="px-3 py-3 font-medium text-highlighted sm:px-4"
              >
                <NuxtLink
                  :to="row.to"
                  class="hover:text-primary hover:underline"
                >
                  {{ row.feature }}
                </NuxtLink>
              </th>
              <td class="px-3 py-3 text-muted sm:px-4">
                <span class="inline-flex items-start gap-2">
                  <UIcon
                    :name="icon[row.stock]"
                    class="mt-0.5 size-4 shrink-0"
                    :class="row.stock === 'no' ? 'text-error/80' : 'text-warning'"
                    aria-hidden="true"
                  />
                  <span class="sr-only">{{ label[row.stock] }}<template v-if="row.stockNote">: </template></span>
                  <span v-if="row.stockNote">{{ row.stockNote }}</span>
                </span>
              </td>
              <td class="px-3 py-3 sm:px-4">
                <UIcon
                  name="i-lucide-check"
                  class="size-5 text-primary"
                  aria-hidden="true"
                />
                <span class="sr-only">Yes</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="mt-4 text-center text-sm">
        <NuxtLink
          to="/concepts/compare"
          class="font-medium text-primary hover:underline"
        >
          Read the full comparison, route by route
        </NuxtLink>
      </p>
    </template>
  </UPageSection>
</template>
