<script setup lang="ts">
import { LoaderIcon } from '@lucide/vue'
import { useEventListener, useIntervalFn } from '@vueuse/core'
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
const errorMessage = useErrorMessage()

const token = ref<SshJoinToken | null>(null)
const command = ref('')
const patterns = computed(() => props.hostGroups.find((g) => g.id === hostGroupId.value)?.host_patterns ?? [])

const create = useAction(async () => {
  // A second token would replace the one whose command is already on its way to the host.
  if (token.value) return
  const { data } = await rpc('ssh_join_tokens.create', { host_group_id: hostGroupId.value })
  command.value = sshJoinCommand(window.location.origin, data.token)
  token.value = data
})

const POLL_MS = 3_000
const waitError = ref('')
let done = false
/** Asks once whether a host has joined. Checks may overlap; the first good answer counts. */
async function check() {
  if (done || !token.value) return
  try {
    const { data } = await rpc('ssh_join_tokens.get', { id: token.value.id })
    if (done) return
    waitError.value = ''
    if (!data.host) return
    done = true
    toast.success(t('sshHosts.dialog.added', { name: data.host.name }))
    emit('joined')
  } catch (error) {
    // The server or the network may be back for the next check; a refusal stays one.
    if (error instanceof RpcError && error.status >= 400 && error.status < 500) waitError.value = errorMessage(error)
  }
}
// An interval, so a request that never ends does not stop the checks.
const { pause, resume } = useIntervalFn(check, POLL_MS, { immediate: false })
watch(token, () => resume())
// Browsers slow down timers of a tab in the background, where it is while the command runs.
onMounted(() => {
  useEventListener(document, 'visibilitychange', () => {
    if (document.visibilityState === 'visible') void check()
  })
  useEventListener(window, 'focus', () => void check())
})
onBeforeUnmount(() => {
  done = true
  pause()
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
          <MetaChip :label="t('sshHosts.command.valid')">{{ durationLabel(Math.max(0, secondsUntil(token.expires_at)), t) }}</MetaChip>
          <MetaChip :label="t('sshHosts.command.use')">{{ t('sshHosts.command.once') }}</MetaChip>
          <InfoTip :text="t('sshHosts.command.tip')" />
        </div>
        <p v-if="waitError" class="text-sm text-destructive" role="alert">{{ waitError }}</p>
        <div v-else class="flex items-center gap-2 text-sm text-muted-foreground" role="status"><LoaderIcon class="size-4 animate-spin" />{{ t('sshHosts.command.waiting') }}</div>
      </template>
    </FieldGroup>
    <DialogFooter>
      <Button type="button" variant="outline" @click="emit('cancel')">{{ token ? t('common.close') : t('common.cancel') }}</Button>
      <Button v-if="!token" type="submit" :loading="create.busy" :disabled="!hostGroupId || !patterns.length">{{ t('sshHosts.command.create') }}</Button>
    </DialogFooter>
  </form>
</template>
