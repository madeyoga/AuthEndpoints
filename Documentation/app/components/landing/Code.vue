<script setup lang="ts">
const props = defineProps<{ lines: string[] }>()

const parts = computed(() => props.lines.join('\n').split(/("[^"]*")/).filter(Boolean))
</script>

<template>
  <pre
    class="lp-code"
    tabindex="0"
    role="region"
    aria-label="Code sample"
  ><code><span
    v-for="(part, index) in parts"
    :key="index"
    :class="{ 'lp-string': part.startsWith('&quot;') }"
  >{{ part }}</span></code></pre>
</template>
