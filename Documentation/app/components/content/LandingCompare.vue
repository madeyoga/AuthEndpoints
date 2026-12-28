<script setup lang="ts">
// "stock" means MapIdentityApi maps it too. Each gap is stated on /concepts/compare.
const groups = [
  {
    title: 'Sign in',
    controls: [
      { label: 'Email and password', stock: true },
      { label: 'Use a passkey', stock: false },
      { label: 'Email me a code', stock: false },
      { label: 'Create account', stock: true },
      { label: 'Forgot password', stock: true }
    ]
  },
  {
    title: 'Account',
    controls: [
      { label: 'Two-factor', stock: true },
      { label: 'Confirm it’s you', stock: false },
      { label: 'Sign out', stock: false }
    ]
  }
]

const sides = [
  { title: 'With MapIdentityApi', all: false },
  { title: 'With AuthEndpoints', all: true }
]
</script>

<template>
  <section
    id="vs-mapidentityapi"
    class="lp"
  >
    <h2>The same form on MapIdentityApi</h2>
    <p class="lp-lead">
      MapIdentityApi ships with ASP.NET Core and maps ten endpoints, all or none. Both use the same Identity users. The gaps are what you would write yourself.
    </p>

    <div class="pair">
      <figure
        v-for="side in sides"
        :key="side.title"
      >
        <figcaption>{{ side.title }}</figcaption>
        <div class="lp-form">
          <template
            v-for="group in groups"
            :key="group.title"
          >
            <h3>{{ group.title }}</h3>
            <ul>
              <li
                v-for="control in group.controls"
                :key="control.label"
                :class="side.all || control.stock ? 'alt' : 'ghost'"
              >
                <span>{{ control.label }}<span
                  v-if="!side.all && !control.stock"
                  class="sr-only"
                >, not mapped</span></span>
              </li>
            </ul>
          </template>
        </div>
      </figure>
    </div>

    <p class="lp-lead">
      <NuxtLink
        to="/concepts/compare"
        class="lp-link"
      >
        Read the full comparison, route by route
      </NuxtLink>
    </p>
  </section>
</template>

<style scoped>
.pair { display: grid; grid-template-columns: repeat(2, minmax(0, 400px)); gap: 30px clamp(30px, 8vw, 150px); margin: 44px 0 34px }
figcaption { margin-bottom: 14px; font-size: 1.4375rem }
.lp-form h3 { margin-bottom: 0 }
ul + h3 { margin-top: 26px }

@media (max-width: 640px) {
  .pair { grid-template-columns: minmax(0, 1fr) }
}
</style>
