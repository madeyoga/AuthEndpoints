<script setup lang="ts">
defineProps<{
  label: string
  options: { id: string, label: string, on: boolean }[]
}>()

const emit = defineEmits<{ pick: [id: string] }>()
</script>

<template>
  <div
    class="lp-pick"
    role="group"
    :aria-label="label"
  >
    <button
      v-for="option in options"
      :key="option.id"
      type="button"
      :aria-pressed="option.on"
      @click="emit('pick', option.id)"
    >
      {{ option.label }}
    </button>
  </div>
</template>
