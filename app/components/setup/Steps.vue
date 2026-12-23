<script setup lang="ts">
import { CheckIcon } from '@lucide/vue'

/** Where someone is in the setup: the steps before `current` are ticked off. */
const props = defineProps<{ steps: string[]; current: number }>()

const { t } = useI18n()
const state = (index: number) => (index < props.current ? 'done' : index === props.current ? 'current' : 'next')
const CIRCLE = {
  done: 'border-primary bg-primary text-primary-foreground',
  current: 'border-primary bg-background text-primary',
  next: 'border-border bg-background text-muted-foreground',
}
</script>

<template>
  <ol class="flex" :aria-label="t('setup.steps.label')">
    <li v-for="(step, index) in steps" :key="step" class="relative flex flex-1 flex-col items-center gap-2 text-center text-sm" :aria-current="state(index) === 'current' ? 'step' : undefined">
      <span v-if="index" class="absolute top-3.5 right-1/2 h-0.5 w-full" :class="index <= current ? 'bg-primary' : 'bg-border'" />
      <span class="relative z-10 flex size-7 items-center justify-center rounded-full border-2 text-xs font-medium" :class="CIRCLE[state(index)]">
        <CheckIcon v-if="state(index) === 'done'" class="size-4" />
        <template v-else>{{ index + 1 }}</template>
      </span>
      <span :class="state(index) === 'next' ? 'text-muted-foreground' : 'font-medium'">{{ step }}</span>
    </li>
  </ol>
</template>
