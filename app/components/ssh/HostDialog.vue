<script setup lang="ts">
import { toast } from 'vue-sonner'

import type { SshHost, SshHostGroup } from '~/types/api'

/**
 * Add a host with one command run on it, or by hand; edit one by hand. By hand means its host
 * group, its names (they must match the group's patterns), where the gateway connects to and its
 * host keys as authorized_keys lines, and it also shows what the host needs to accept logins from
 * the gateway.
 */
const open = defineModel<boolean>('open', { default: false })
const props = defineProps<{ host: SshHost | null; hostGroups: SshHostGroup[]; defaultHostGroupId?: string }>()
const emit = defineEmits<{ saved: [host?: SshHost] }>()
const { t } = useI18n()
const rpc = useRpc()
const auth = useAuthStore()
const errorMessage = useErrorMessage()
const showError = useErrorToast()

const canCommand = computed(() => !props.host && auth.can('instance', 'create_ssh_join_token'))
const way = ref<'command' | 'manual'>('command')
const manual = computed(() => !canCommand.value || way.value === 'manual')

const hostGroupId = ref('')
const name = ref('')
const hostnames = ref<string[]>([])
const keys = ref('')
const address = ref('')
const port = ref<number | string>(22)
const recording = ref<'group' | 'on' | 'off'>('group')
const formError = ref('')
const canRecord = computed(() => !!props.host && auth.can('instance', 'manage_ssh_host_groups'))

const keyLines = computed(() => keys.value.split('\n').map((line) => line.trim()).filter(Boolean))
const ready = computed(() => !!hostGroupId.value && hostnames.value.length > 0 && keyLines.value.length > 0)
const NAME = /^[a-z0-9*]([a-z0-9.*-]*[a-z0-9])?$/
const checkName = (value: string) => (NAME.test(value) ? null : t('sshHosts.dialog.invalidName'))

const recordingOf = (host: SshHost | null) => (host?.record_sessions == null ? 'group' : host.record_sessions ? 'on' : 'off')

watch(open, (isOpen) => {
  formError.value = ''
  if (!isOpen) return
  way.value = 'command'
  hostGroupId.value = props.host?.host_group.id ?? props.defaultHostGroupId ?? props.hostGroups[0]?.id ?? ''
  name.value = props.host?.name ?? ''
  hostnames.value = [...(props.host?.hostnames ?? [])]
  keys.value = (props.host?.public_keys ?? []).join('\n')
  address.value = props.host?.address ?? ''
  port.value = props.host?.port ?? 22
  recording.value = recordingOf(props.host)
})

const patterns = computed(() => props.hostGroups.find((g) => g.id === hostGroupId.value)?.host_patterns ?? [])

// What sshd on the host needs, so it accepts the certificates that the gateway signs in with.
const caKeys = ref('')
watch([open, manual], async () => {
  if (!open.value || props.host || !manual.value || caKeys.value) return
  try {
    caKeys.value = (await rpc('ssh_cas.list')).data.map((key) => key.public_key).join('\n')
  } catch (error) {
    showError(error)
  }
})

function joined() {
  open.value = false
  emit('saved')
}

const submit = useAction(async () => {
  formError.value = ''
  const target = { address: address.value.trim() || null, port: Number(port.value) || 22 }
  // Only sent when it changed: it needs an admin who confirmed it is them.
  const record = recording.value === recordingOf(props.host) ? {} : { record_sessions: { group: null, on: true, off: false }[recording.value] }
  try {
    const res = props.host
      ? await rpc('ssh_hosts.update', { id: props.host.id, name: name.value.trim() || undefined, host_group_id: hostGroupId.value, hostnames: hostnames.value, public_keys: keyLines.value, ...target, ...record })
      : await rpc('ssh_hosts.create', { host_group_id: hostGroupId.value, name: name.value.trim() || undefined, hostnames: hostnames.value, public_keys: keyLines.value, ...target })
    auth.remember(res.data)
    toast.success(t(props.host ? 'sshHosts.dialog.saved' : 'sshHosts.dialog.added', { name: res.data.name }))
    open.value = false
    emit('saved', res.data)
  } catch (error) {
    if (!(error instanceof RpcError) || (error.status !== 400 && error.status !== 409 && error.status !== 404)) throw error
    formError.value = errorMessage(error)
  }
})
</script>

<template>
  <Dialog v-model:open="open">
    <DialogScrollContent class="sm:max-w-lg">
      <DialogHeader>
        <DialogTitle>{{ host ? t('sshHosts.dialog.editTitle') : t('sshHosts.dialog.addTitle') }}</DialogTitle>
        <DialogDescription class="sr-only">{{ t('sshHosts.dialog.addTitle') }}</DialogDescription>
      </DialogHeader>
      <Tabs v-if="canCommand" v-model="way">
        <TabsList class="w-full">
          <TabsTrigger value="command">{{ t('sshHosts.dialog.way.command') }}</TabsTrigger>
          <TabsTrigger value="manual">{{ t('sshHosts.dialog.way.manual') }}</TabsTrigger>
        </TabsList>
      </Tabs>
      <SshHostCommand v-if="!manual" v-model:host-group-id="hostGroupId" :host-groups="hostGroups" @joined="joined" @cancel="open = false" />
      <form v-else class="flex min-w-0 flex-col gap-4" @submit.prevent="submit()">
        <FieldGroup>
          <Field>
            <FieldLabel for="host-group">{{ t('sshHosts.dialog.hostGroup') }}</FieldLabel>
            <Select v-model="hostGroupId">
              <SelectTrigger id="host-group" class="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem v-for="group in hostGroups" :key="group.id" :value="group.id">{{ group.name }}</SelectItem>
              </SelectContent>
            </Select>
          </Field>
          <ChipInput
            id="host-names"
            v-model="hostnames"
            :label="t('sshHosts.dialog.hostNames')"
            :info="patterns.length ? t('sshHosts.dialog.hostNamesTip', { patterns: patterns.join(', ') }) : t('sshHosts.dialog.hostNamesTipNone')"
            :placeholder="t('sshHosts.dialog.hostNamesPlaceholder')"
            :check="checkName"
            lowercase
            mono
          />
          <Field>
            <div class="flex items-center gap-1.5">
              <FieldLabel for="host-name">{{ t('sshHosts.dialog.name') }}</FieldLabel>
              <InfoTip :text="t('sshHosts.dialog.nameTip')" />
            </div>
            <Input id="host-name" v-model="name" maxlength="253" autocomplete="off" :placeholder="hostnames[0] ?? ''" />
          </Field>
          <div class="grid gap-4 sm:grid-cols-[1fr_7rem]">
            <Field>
              <div class="flex items-center gap-1.5">
                <FieldLabel for="host-address">{{ t('sshHosts.dialog.address') }}</FieldLabel>
                <InfoTip :text="t('sshHosts.dialog.addressTip')" />
              </div>
              <Input id="host-address" v-model="address" maxlength="253" autocomplete="off" spellcheck="false" class="font-mono" :placeholder="hostnames[0] ?? ''" />
            </Field>
            <Field>
              <FieldLabel for="host-port">{{ t('sshGateways.dialog.port') }}</FieldLabel>
              <Input id="host-port" v-model="port" type="number" min="1" max="65535" required />
            </Field>
          </div>
          <Field v-if="canRecord">
            <FieldLabel for="host-recording">{{ t('sshHosts.dialog.recording') }}</FieldLabel>
            <Select v-model="recording">
              <SelectTrigger id="host-recording" class="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem v-for="value in ['group', 'on', 'off']" :key="value" :value="value">{{ t(`sshHosts.dialog.recordingOption.${value}`) }}</SelectItem>
              </SelectContent>
            </Select>
          </Field>
          <Field>
            <div class="flex items-center gap-1.5">
              <FieldLabel for="host-keys">{{ t('sshHosts.dialog.keys') }}</FieldLabel>
              <InfoTip :text="t('sshHosts.dialog.keysTip')" />
            </div>
            <Textarea id="host-keys" v-model="keys" rows="4" required spellcheck="false" autocomplete="off" class="font-mono text-xs break-all" :placeholder="t('sshHosts.dialog.keysPlaceholder')" />
          </Field>
          <div v-if="caKeys && !host" class="flex min-w-0 flex-col gap-3 rounded-md border p-3">
            <div class="flex items-center gap-1.5 text-sm font-medium">{{ t('sshHosts.dialog.setup') }}<InfoTip :text="t('sshHosts.dialog.setupTip')" /></div>
            <CaCopyField :label="SSH_CA_FILE" :value="caKeys" />
            <CaCopyField label="/etc/ssh/sshd_config" :value="`TrustedUserCAKeys ${SSH_CA_FILE}`" />
          </div>
          <p v-if="formError" class="text-sm text-destructive" role="alert">{{ formError }}</p>
        </FieldGroup>
        <DialogFooter>
          <Button type="button" variant="outline" @click="open = false">{{ t('common.cancel') }}</Button>
          <Button type="submit" :loading="submit.busy" :disabled="!ready">{{ host ? t('common.save') : t('sshHosts.dialog.add') }}</Button>
        </DialogFooter>
      </form>
    </DialogScrollContent>
  </Dialog>
</template>
