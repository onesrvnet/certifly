<script setup lang="ts">
import { CheckIcon, MinusIcon, XIcon } from '@lucide/vue'

import type { Checklist, ChecklistItem } from '~/types/api'

/**
 * What is left to set up on a new instance (admins). The first open item is explained and has the
 * main button; the others only link to where they are done.
 */
const props = defineProps<{ checklist: Checklist }>()
const emit = defineEmits<{ change: [checklist: Checklist] }>()

const { t } = useI18n()
const rpc = useRpc()

const PAGES: Record<ChecklistItem, string> = {
  ca: '/certificate-authorities/start',
  certificate: '/certificates/issue',
  invite: '/settings/users?invite=1',
  alerts: '/alerts',
  sign_on: '/settings/sign-on',
  ssh_gateway: '/ssh/gateways',
  ssh_host: '/ssh/hosts',
}
const settled = computed(() => props.checklist.items.filter((item) => item.state !== 'open').length)
const total = computed(() => props.checklist.items.length)
const next = computed(() => props.checklist.items.find((item) => item.state === 'open')?.key)

const update = useAction(async (body: { visible?: boolean; skip?: ChecklistItem; unskip?: ChecklistItem }) => {
  emit('change', (await rpc('setup_checklist.update', body)).data)
})
</script>

<template>
  <Card>
    <CardHeader class="items-center">
      <CardTitle>{{ next ? t('checklist.title') : t('checklist.finished') }}</CardTitle>
      <CardAction class="row-span-1 flex items-center gap-2 self-center">
        <span class="text-sm text-muted-foreground tabular-nums">{{ t('checklist.progress', { done: settled, total }) }}</span>
        <Button variant="ghost" size="icon" class="size-8" :title="t('checklist.hide')" :aria-label="t('checklist.hide')" :disabled="update.busy" @click="update({ visible: false })"><XIcon /></Button>
      </CardAction>
    </CardHeader>
    <CardContent class="flex flex-col gap-4">
      <div class="h-1.5 overflow-hidden rounded-full bg-muted" role="progressbar" :aria-label="t('checklist.title')" :aria-valuenow="settled" aria-valuemin="0" :aria-valuemax="total">
        <div class="h-full rounded-full bg-primary transition-[width] motion-reduce:transition-none" :style="{ width: `${(settled / total) * 100}%` }" />
      </div>
      <ul class="divide-y">
        <li v-for="item in checklist.items" :key="item.key" class="flex flex-wrap items-center gap-x-3 gap-y-2 py-2.5">
          <span
            class="flex size-5 shrink-0 items-center justify-center rounded-full border"
            :class="item.state === 'done' ? 'border-primary bg-primary text-primary-foreground' : 'text-muted-foreground'"
          >
            <CheckIcon v-if="item.state === 'done'" class="size-3.5" />
            <MinusIcon v-else-if="item.state === 'skipped'" class="size-3.5" />
          </span>
          <div class="flex min-w-20 flex-1 flex-col">
            <span class="text-sm" :class="item.state === 'open' ? 'font-medium' : 'text-muted-foreground'">
              {{ t(`checklist.items.${item.key}.title`) }}
              <span class="sr-only">{{ t(`checklist.states.${item.state}`) }}</span>
            </span>
            <span v-if="item.key === next" class="text-sm text-muted-foreground">{{ t(`checklist.items.${item.key}.text`) }}</span>
          </div>
          <div class="flex items-center gap-1">
            <Button v-if="item.state === 'skipped'" variant="ghost" size="sm" class="h-7 text-muted-foreground" :disabled="update.busy" @click="update({ unskip: item.key })">{{ t('checklist.unskip') }}</Button>
            <template v-else-if="item.state === 'open'">
              <Button v-if="item.optional" variant="ghost" size="sm" class="h-7 text-muted-foreground" :disabled="update.busy" @click="update({ skip: item.key })">{{ t('checklist.skip') }}</Button>
              <Button :variant="item.key === next ? 'default' : 'outline'" size="sm" class="h-7" as-child>
                <NuxtLink :to="PAGES[item.key]">{{ t(`checklist.items.${item.key}.button`) }}</NuxtLink>
              </Button>
            </template>
          </div>
        </li>
      </ul>
    </CardContent>
  </Card>
</template>
