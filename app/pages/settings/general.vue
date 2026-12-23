<script setup lang="ts">
import { toast } from 'vue-sonner'

import type { Checklist } from '~/types/api'

/** Instance settings (admins). Kept minimal: more settings appear here as features need them. */
definePageMeta({ titleKey: 'settings.title', requires: ['instance', 'read_settings'] })

const { t } = useI18n()
const rpc = useRpc()
const auth = useAuthStore()

useHead({ title: () => t('settings.general.title') })


const { data: settings } = await useAsyncData('settings', async () => (await rpc('settings.list')).data, { default: () => ({}) as Record<string, unknown> })

const saved = computed(() => (typeof settings.value['instance.name'] === 'string' ? (settings.value['instance.name'] as string) : ''))
const name = ref(saved.value)
const canUpdate = computed(() => auth.can('instance', 'update_settings'))
const dirty = computed(() => name.value.trim() !== saved.value)

const RETENTION = 'ssh.recording_retention_days'
const RETENTION_DEFAULT = 90
const savedDays = computed(() => (typeof settings.value[RETENTION] === 'number' ? (settings.value[RETENTION] as number) : RETENTION_DEFAULT))
const days = ref<number | string>(savedDays.value)
const daysValid = computed(() => Number.isInteger(days.value) && Number(days.value) >= 1 && Number(days.value) <= 3650)

const saveDays = useAction(async () => {
  settings.value = (await rpc('settings.update', { key: RETENTION, value: Number(days.value) })).data
  toast.success(t('common.saved'))
})

const { data: checklist } = await useAsyncData('setup-checklist', async () => (await rpc('setup_checklist.get')).data, { default: () => null as Checklist | null })
const showChecklist = useAction(async (visible: boolean) => {
  checklist.value = (await rpc('setup_checklist.update', { visible })).data
  toast.success(t('common.saved'))
})

const save = useAction(async () => {
  settings.value = (await rpc('settings.update', { key: 'instance.name', value: name.value.trim() })).data
  toast.success(t('common.saved'))
})
</script>

<template>
  <div class="flex flex-col gap-10">
    <SettingsSection :title="t('settings.general.title')" :description="t('settings.general.description')">
      <form class="flex max-w-md flex-col gap-6" @submit.prevent="save">
        <FieldGroup>
          <Field>
            <FieldLabel for="instance-name">{{ t('settings.general.name') }}</FieldLabel>
            <Input id="instance-name" v-model="name" maxlength="100" :placeholder="t('settings.general.namePlaceholder')" :disabled="!canUpdate" />
            <FieldDescription>{{ t('settings.general.nameHint') }}</FieldDescription>
          </Field>
        </FieldGroup>
        <div>
          <Button type="submit" :loading="save.busy" :disabled="!canUpdate || !dirty || !name.trim()">{{ t('common.save') }}</Button>
        </div>
      </form>
    </SettingsSection>

    <SettingsSection :title="t('checklist.title')" :description="t('checklist.setting')">
      <div class="flex items-center gap-2">
        <Switch id="show-checklist" :model-value="checklist?.visible ?? false" :disabled="!canUpdate || showChecklist.busy" @update:model-value="showChecklist" />
        <Label for="show-checklist">{{ t('checklist.show') }}</Label>
      </div>
    </SettingsSection>

    <SettingsSection :title="t('settings.general.recordings')" :description="t('settings.general.recordingsDescription')">
      <form class="flex max-w-md flex-col gap-6" @submit.prevent="saveDays">
        <Field>
          <div class="flex items-center gap-1.5">
            <FieldLabel for="recording-days">{{ t('settings.general.retention') }}</FieldLabel>
            <InfoTip :text="t('settings.general.retentionTip')" />
          </div>
          <div class="flex items-center gap-2">
            <Input id="recording-days" v-model.number="days" type="number" min="1" max="3650" step="1" required :disabled="!canUpdate" class="w-28" />
            <span class="text-sm text-muted-foreground">{{ t('ssh.units.days') }}</span>
          </div>
        </Field>
        <div>
          <Button type="submit" :loading="saveDays.busy" :disabled="!canUpdate || !daysValid || days === savedDays">{{ t('common.save') }}</Button>
        </div>
      </form>
    </SettingsSection>
  </div>
</template>
