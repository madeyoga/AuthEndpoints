<script setup lang="ts">
const { methods } = useLandingDemo()

const labels: Record<keyof AuthMethods, string> = { password: 'Password', passkeys: 'Passkeys', email: 'Emailed code', jwt: 'JWT session' }
const checks: { id: RouteCheck, label: string }[] = [
  { id: 'user', label: 'Signed in' },
  { id: 'stepUp', label: 'Step-up' },
  { id: 'rateLimit', label: 'Rate limit' },
  { id: 'csrf', label: 'CSRF token' }
]

const routes = computed(() => mappedRoutes(methods.value))
const options = computed(() => Object.entries(labels).map(([id, label]) => ({ id, label, on: methods.value[id as keyof AuthMethods] })))

function toggle(id: string) {
  const next = { ...methods.value, [id]: !methods.value[id as keyof AuthMethods] }
  // An app needs a way to sign in, so the last one stays on.
  if (next.password || next.passkeys || next.email) {
    methods.value = next
  }
}
</script>

<template>
  <section
    id="mapped-for-you"
    class="lp"
  >
    <div class="lp-split head">
      <h2 aria-live="polite">
        {{ routes.length }} endpoints, and what each one checks
      </h2>
      <div>
        <p class="lp-lead">
          Add a sign-in method and its endpoints join the list. Requests signed in with a bearer token skip the CSRF check.
        </p>
        <LandingPick
          label="Sign-in methods"
          :options="options"
          @pick="toggle"
        />
      </div>
    </div>

    <table>
      <thead>
        <tr>
          <th scope="col">
            Endpoint
          </th>
          <th
            v-for="check in checks"
            :key="check.id"
            scope="col"
          >
            {{ check.label }}
          </th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="route in routes"
          :key="route.method + route.path"
        >
          <th scope="row">
            <code><span class="verb">{{ route.method }}</span> {{ route.path }}</code>
          </th>
          <td
            v-for="check in checks"
            :key="check.id"
            :class="{ no: !route.checks.includes(check.id) }"
            :data-label="check.label"
          >
            <span>{{ route.checks.includes(check.id) ? 'Yes' : 'No' }}</span>
          </td>
        </tr>
      </tbody>
    </table>
    <p class="lp-lead">
      <NuxtLink
        to="/modules/endpoints"
        class="lp-link"
      >
        Open the endpoint reference
      </NuxtLink>
    </p>
  </section>
</template>

<style scoped>
.head { grid-template-columns: 2fr 3fr; align-items: end; margin-bottom: 30px }
.head .lp-lead { margin: 0 0 16px }
thead th { position: sticky; top: var(--ui-header-height); background: var(--lp-ground) }
thead th:not(:first-child) { width: 13% }
tbody th { font-weight: 400 }
tbody code { font-size: 0.96875rem; overflow-wrap: anywhere }
tbody tr { animation: added .9s ease-out }
.verb { display: inline-block; width: 4.6em; color: var(--lp-soft) }
.no { color: var(--lp-soft); opacity: .8 }

@keyframes added { from { background: color-mix(in srgb, var(--lp-yes) 28%, transparent) } }

@media (max-width: 1000px) {
  .head { grid-template-columns: minmax(0, 1fr) }
}

@media (max-width: 640px) {
  thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%) }
  tbody tr { display: flex; flex-wrap: wrap; gap: 0 14px; padding: 10px 0 }
  tbody th { flex: 0 0 100%; padding: 0 }
  tbody td { padding: 0; color: var(--lp-soft); font-size: 0.9375rem }
  tbody td.no { display: none }
  tbody td::before { content: attr(data-label) }
  tbody td span { display: none }
}

@media (prefers-reduced-motion: reduce) {
  tbody tr { animation: none }
}
</style>
