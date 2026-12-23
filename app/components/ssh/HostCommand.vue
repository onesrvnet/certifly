<script setup lang="ts">
import { LoaderIcon } from '@lucide/vue'
import { toast } from 'vue-sonner'

import type { SshHostGroup, SshJoinToken } from '~/types/api'

/**
 * Add a host with one command: makes a join token for the chosen host group, shows the command
 * once, and waits until a host has used it. The token is dropped when the dialog closes.
 */
const hostGroupId = defineModel<string>('hostGroupId', { required: true })
const props = defineProps<{ hostGroups: SshHostGroup[] }>()
const emit = defineEmits<{ joined: []; cancel: [] }>()
const { t } = useI18n()
const rpc = useRpc()

const token = ref<SshJoinToken | null>(null)
const command = ref('')
const patterns = computed(() => props.hostGroups.find((g) => g.id === hostGroupId.value)?.host_patterns ?? [])

const create = useAction(async () => {
  const { data } = await rpc('ssh_join_tokens.create', { host_group_id: hostGroupId.value })
  command.value = sshJoinCommand(window.location.origin, data.token ?? '')
  token.value = data
})

const POLL_MS = 3_000
let timer: ReturnType<typeof setTimeout> | undefined
let closed = false
async function check() {
  if (closed || !token.value) return
  try {
    const { data } = await rpc('ssh_join_tokens.list', { host_group_id: token.value.host_group.id, status: 'used', limit: 200 })
    const used = data.find((row) => row.id === token.value?.id)
    if (closed) return
    if (used) {
      toast.success(t('sshHosts.dialog.added', { name: used.host?.name ?? '' }))
      emit('joined')
      return
    }
  } catch {
    // Asked again in a moment.
  }
  if (!closed) timer = setTimeout(check, POLL_MS)
}
watch(token, () => (timer = setTimeout(check, POLL_MS)))
onBeforeUnmount(() => {
  closed = true
  clearTimeout(timer)
})
</script>

<template>
  <form class="flex min-w-0 flex-col gap-4" @submit.prevent="create()">
    <FieldGroup>
      <Field>
        <FieldLabel for="join-host-group">{{ t('sshHosts.dialog.hostGroup') }}</FieldLabel>
        <Select v-model="hostGroupId" :disabled="!!token">
          <SelectTrigger id="join-host-group" class="w-full"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem v-for="group in hostGroups" :key="group.id" :value="group.id">{{ group.name }}</SelectItem>
          </SelectContent>
        </Select>
      </Field>
      <Alert v-if="!patterns.length" class="border-warning/40 bg-warning-soft text-warning">
        <AlertDescription class="text-foreground">{{ t('sshHosts.dialog.hostNamesTipNone') }}</AlertDescription>
      </Alert>
      <template v-if="token">
        <CaCopyField :label="t('sshHosts.command.label')" :value="command" />
        <div class="flex flex-wrap items-center gap-2">
          <MetaChip :label="t('sshJoinTokens.created.valid')">{{ durationLabel(Math.max(0, secondsUntil(token.expires_at)), t) }}</MetaChip>
          <MetaChip :label="t('sshJoinTokens.created.use')">{{ t('sshJoinTokens.created.singleUse') }}</MetaChip>
          <InfoTip :text="t('sshHosts.command.tip')" />
        </div>
        <div class="flex items-center gap-2 text-sm text-muted-foreground" role="status"><LoaderIcon class="size-4 animate-spin" />{{ t('sshHosts.command.waiting') }}</div>
      </template>
    </FieldGroup>
    <DialogFooter>
      <Button type="button" variant="outline" @click="emit('cancel')">{{ token ? t('common.close') : t('common.cancel') }}</Button>
      <Button v-if="!token" type="submit" :loading="create.busy" :disabled="!hostGroupId || !patterns.length">{{ t('sshHosts.command.create') }}</Button>
    </DialogFooter>
  </form>
</template>
