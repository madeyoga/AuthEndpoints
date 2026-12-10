<script setup lang="ts">
const items = [
  {
    icon: 'i-lucide-wand-sparkles',
    title: 'One builder',
    description: 'AddAuthEndpoints takes one call per sign-in method. MapAuthEndpoints maps what you added.',
    to: '/modules/add-auth-endpoints'
  },
  {
    icon: 'i-lucide-database',
    title: 'Pluggable storage',
    description: 'EF Core lives in its own package. Any other store can implement the store interfaces.',
    to: '/guides/custom-stores'
  },
  {
    icon: 'i-lucide-zap',
    title: 'Native AOT',
    description: 'Trimmable packages and source-generated JSON. Apps on the JIT need no change.',
    to: '/modules/add-auth-endpoints#give-the-key-type-native-aot'
  },
  {
    icon: 'i-lucide-server-cog',
    title: 'Your own OAuth server',
    description: 'AuthEndpoints.OpenIddict lets other apps, CLIs, and MCP clients sign your users in.',
    to: '/modules/openiddict'
  },
  {
    icon: 'i-lucide-lock-keyhole',
    title: 'Stricter account security',
    description: 'Unique emails, step-up before linking an account, and wrong step-up codes count toward lockout.',
    to: '/upgrade/to-5#account-security-is-stricter'
  }
]
</script>

<template>
  <UPageSection
    id="new-in-5"
    class="scroll-mt-24 dark:bg-zinc-950"
    :ui="{ container: 'py-16 sm:py-20 lg:py-24' }"
  >
    <template #title>
      New in 5.0
    </template>

    <template #description>
      Routes, database schema, cookies, and token formats are unchanged, so upgrading from 4.x signs nobody out.
    </template>

    <template #body>
      <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <UPageCard
          v-for="item in items"
          :key="item.title"
          :to="item.to"
          variant="outline"
          :icon="item.icon"
          :title="item.title"
          :description="item.description"
          :ui="{ leadingIcon: 'text-primary' }"
        />
      </div>
    </template>

    <template #links>
      <UButton
        to="/changelog/"
        color="neutral"
        variant="outline"
        trailing-icon="i-lucide-arrow-right"
      >
        Release notes
      </UButton>
      <UButton
        to="/upgrade/to-5/"
        color="neutral"
        variant="ghost"
        trailing-icon="i-lucide-arrow-right"
      >
        Upgrade from 4.x
      </UButton>
    </template>
  </UPageSection>
</template>
