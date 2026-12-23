<script setup lang="ts">
import { InfoIcon, TriangleAlertIcon } from '@lucide/vue'
import { toast } from 'vue-sonner'

import type { MailSettings } from '~/types/api'

/** The mail server (admins). */
definePageMeta({ titleKey: 'settings.title', requires: ['instance', 'read_settings'] })

const { t } = useI18n()
const rpc = useRpc()
const auth = useAuthStore()

useHead({ title: () => t('settings.email.title') })

const { data: settings } = await useAsyncData('mail-settings', async () => (await rpc('mail_settings.get')).data, { default: () => null as MailSettings | null })
const readOnly = computed(() => settings.value?.source === 'env')

const removing = ref(false)
const remove = useAction(async () => {
  try {
    settings.value = (await rpc('mail_settings.delete')).data
    toast.success(t('settings.email.remove.done'))
  } finally {
    removing.value = false
  }
})
</script>

<template>
  <SettingsSection v-if="settings" :title="t('settings.email.title')" :description="t('settings.email.description')">
    <div class="flex max-w-xl flex-col gap-6">
      <div>
        <Badge :variant="settings.smtp ? 'default' : 'outline'">{{ t(`settings.email.status.${settings.source}`) }}</Badge>
      </div>

      <Alert v-if="settings.source === 'log'">
        <InfoIcon />
        <AlertTitle>{{ t('settings.email.logTitle') }}</AlertTitle>
        <AlertDescription>{{ t('settings.email.log') }}</AlertDescription>
      </Alert>

      <template v-if="readOnly">
        <Alert>
          <InfoIcon />
          <AlertDescription class="text-foreground">{{ t('settings.email.fromEnv') }}</AlertDescription>
        </Alert>
        <div v-if="settings.smtp" class="flex flex-wrap gap-2">
          <MetaChip :label="t('settings.email.server')"><span class="font-mono">{{ settings.smtp.host }}:{{ settings.smtp.port }}</span></MetaChip>
          <MetaChip v-if="settings.smtp.username" :label="t('settings.email.username')">{{ settings.smtp.username }}</MetaChip>
          <MetaChip :label="t('settings.email.fromAddress')">{{ settings.smtp.from_address }}</MetaChip>
        </div>
      </template>

      <SettingsMailForm :settings="settings" @saved="(saved) => (settings = saved)">
        <template #actions="{ busy }">
          <Button v-if="settings.source === 'stored' && auth.can('instance', 'update_settings')" type="button" variant="ghost" class="text-destructive sm:ml-auto" :disabled="busy" @click="removing = true">{{ t('settings.email.remove.button') }}</Button>
        </template>
      </SettingsMailForm>
    </div>

    <Dialog v-model:open="removing">
      <DialogContent class="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{{ t('settings.email.remove.title') }}</DialogTitle>
          <DialogDescription>{{ t('settings.email.remove.text') }}</DialogDescription>
        </DialogHeader>
        <Alert v-if="settings.email_only_users" variant="destructive">
          <TriangleAlertIcon />
          <AlertDescription>{{ t('settings.email.remove.people', settings.email_only_users) }}</AlertDescription>
        </Alert>
        <DialogFooter>
          <Button variant="outline" @click="removing = false">{{ t('common.cancel') }}</Button>
          <Button variant="destructive" :loading="remove.busy" @click="remove()">{{ t('settings.email.remove.button') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </SettingsSection>
</template>
