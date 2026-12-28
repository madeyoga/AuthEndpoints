<script setup lang="ts">
const { footer } = useAppConfig()
</script>

<template>
  <UFooter>
    <template #left>
      {{ footer.credits }}
    </template>

    <nav
      v-if="footer?.nav"
      aria-label="Footer"
      class="flex flex-wrap justify-center gap-x-5 gap-y-2 text-sm"
    >
      <NuxtLink
        v-for="link in footer.nav"
        :key="link.to"
        :to="link.to"
        class="text-muted hover:text-highlighted"
      >
        {{ link.label }}
      </NuxtLink>
    </nav>

    <template #right>
      <UColorModeButton v-if="footer?.colorMode" />

      <template v-if="footer?.links">
        <UButton
          v-for="(link, index) of footer?.links"
          :key="index"
          v-bind="{ color: 'neutral', variant: 'ghost', ...link }"
        />
      </template>
    </template>
  </UFooter>
</template>
