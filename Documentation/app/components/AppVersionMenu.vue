<script setup lang="ts">
import { CURRENT_DOCS_VERSION, DOCS_VERSIONS, docsVersionHref } from '#shared/versions'

const route = useRoute()

// The other version is a separate site, so its link is external: a full page load, without this site's base URL.
const items = computed(() => DOCS_VERSIONS.map((version) => {
  const current = version === CURRENT_DOCS_VERSION
  return {
    label: version.label,
    description: version.description,
    active: current,
    current,
    ...(current ? {} : { to: docsVersionHref(version, route.path), external: true })
  }
}))
</script>

<template>
  <UDropdownMenu
    :items="items"
    :content="{ align: 'start' }"
    :ui="{ content: 'w-52' }"
  >
    <UButton
      :label="CURRENT_DOCS_VERSION.label"
      :aria-label="`Docs version: ${CURRENT_DOCS_VERSION.label}`"
      color="neutral"
      variant="outline"
      size="xs"
      trailing-icon="i-lucide-chevron-down"
    />

    <template #item-trailing="{ item }">
      <UIcon
        v-if="item.current"
        name="i-lucide-check"
        class="size-4 shrink-0 text-primary"
      />
    </template>
  </UDropdownMenu>
</template>
