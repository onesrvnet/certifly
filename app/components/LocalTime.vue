<script setup lang="ts">
/**
 * A moment in the person's own time zone. Only the browser knows that zone, so the server
 * renders nothing here and both sides agree.
 */
const props = defineProps<{ value: string; format?: Intl.DateTimeFormatOptions }>()
const { d } = useI18n()
const label = computed(() => d(new Date(props.value), props.format ?? { dateStyle: 'medium', timeStyle: 'short' }))
</script>

<template>
  <ClientOnly><time :datetime="value">{{ label }}</time></ClientOnly>
</template>
