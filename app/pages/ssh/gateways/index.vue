<script setup lang="ts">
import { EllipsisIcon, PlusIcon, WaypointsIcon } from '@lucide/vue'
import { toast } from 'vue-sonner'

import type { OnceSecret } from '~/components/OnceSecretDialog.vue'
import type { SshGateway } from '~/types/api'

/** The SSH gateways: where people connect to, whether each one is up, how to install one, and the CA key hosts trust them by. */
definePageMeta({ titleKey: 'nav.sshGateways', requires: ['instance', 'read_ssh_gateways'] })

const { t, locale } = useI18n()
const rpc = useRpc()
const auth = useAuthStore()

useHead({ title: () => t('nav.sshGateways') })

/** Gateways report every few seconds. */
const ONLINE_SECONDS = 60

const { data: gateways, refresh } = await useAsyncData(
  'ssh-gateways',
  async () => {
    const all: SshGateway[] = []
    let cursor: string | undefined
    do {
      const res = await rpc('ssh_gateways.list', { cursor, limit: 200 })
      all.push(...res.data)
      cursor = res.next_cursor ?? undefined
    } while (cursor)
    return all
  },
  { default: () => [] as SshGateway[] },
)
const canManage = computed(() => auth.can('instance', 'manage_ssh_gateways'))
const stateOf = (gateway: SshGateway) => (!gateway.enrolled ? 'waiting' : gateway.last_seen_at && -secondsUntil(gateway.last_seen_at) < ONLINE_SECONDS ? 'online' : 'offline')
const STYLE = { waiting: 'border-warning/30 bg-warning-soft text-warning', online: 'border-success/30 bg-success-soft text-success', offline: 'border-danger/30 bg-danger-soft text-danger' }

// After an install the gateway shows up by itself.
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => (timer = setInterval(() => !document.hidden && gateways.value.length && void refresh(), 10_000)))
onBeforeUnmount(() => clearInterval(timer))

const dialogOpen = ref(false)
const editing = ref<SshGateway | null>(null)
function openDialog(gateway: SshGateway | null) {
  editing.value = gateway
  dialogOpen.value = true
}

const caKeys = useTemplateRef('caKeys')
const secret = ref<OnceSecret | null>(null)
function showToken(gateway: SshGateway, token: string) {
  secret.value = {
    title: t('sshGateways.setup.title', { name: gateway.name }),
    fields: [{ label: t('sshGateways.setup.token'), value: token }],
    example: { label: t('sshGateways.setup.command'), value: `sudo ./certifly-gateway install --server ${window.location.origin} ${token}` },
    facts: [
      { label: t('sshGateways.setup.valid'), value: durationLabel(24 * 3600, t) },
      { label: t('sshGateways.setup.use'), value: t('sshGateways.setup.once') },
    ],
  }
  void refresh()
  // The first gateway comes with the first CA key.
  void caKeys.value?.refresh()
}
const newToken = useAction(async (gateway: SshGateway) => {
  const { data } = await rpc('ssh_gateways.regenerate_setup_token', { id: gateway.id })
  showToken(data, data.setup_token ?? '')
})

const deleting = ref<SshGateway | null>(null)
const remove = useAction(async () => {
  if (!deleting.value) return
  await rpc('ssh_gateways.delete', { id: deleting.value.id })
  toast.success(t('sshGateways.deleted', { name: deleting.value.name }))
  deleting.value = null
  await refresh()
})
</script>

<template>
  <div class="mx-auto flex w-full max-w-5xl flex-col gap-6 p-4 md:p-10">
    <div v-if="canManage && gateways.length" class="flex justify-end">
      <Button @click="openDialog(null)"><PlusIcon />{{ t('sshGateways.add') }}</Button>
    </div>

    <div v-if="!gateways.length" class="flex flex-col items-center gap-3 rounded-lg border border-dashed px-6 py-16 text-center">
      <span class="flex size-12 items-center justify-center rounded-full bg-brand-soft text-primary"><WaypointsIcon class="size-6" /></span>
      <h3 class="text-lg font-medium">{{ t('sshGateways.empty') }}</h3>
      <p class="max-w-md text-sm text-muted-foreground">{{ t('sshGateways.emptyHint') }}</p>
      <Button v-if="canManage" @click="openDialog(null)"><PlusIcon />{{ t('sshGateways.add') }}</Button>
    </div>

    <Card v-for="gateway in gateways" :key="gateway.id">
      <CardHeader>
        <div class="flex min-w-0 items-center justify-between gap-2">
          <div class="flex min-w-0 flex-wrap items-center gap-2">
            <CardTitle class="break-words">{{ gateway.name }}</CardTitle>
            <Badge variant="outline" :class="STYLE[stateOf(gateway)]">{{ t(`sshGateways.state.${stateOf(gateway)}`) }}</Badge>
          </div>
          <DropdownMenu v-if="canManage">
            <DropdownMenuTrigger as-child>
              <Button variant="ghost" size="icon-sm" :icon="EllipsisIcon" :aria-label="t('sshGateways.actions')" />
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem @select="openDialog(gateway)">{{ t('sshGateways.edit') }}</DropdownMenuItem>
              <DropdownMenuItem @select="newToken(gateway)">{{ t('sshGateways.newToken') }}</DropdownMenuItem>
              <DropdownMenuItem variant="destructive" @select="deleting = gateway">{{ t('sshGateways.delete') }}</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </CardHeader>
      <CardContent class="flex flex-col gap-3">
        <div class="flex flex-wrap gap-2">
          <MetaChip :label="t('sshGateways.address')"><span class="font-mono">{{ gateway.public_host }}</span></MetaChip>
          <MetaChip :label="t('sshGateways.dialog.port')">{{ gateway.public_port }}</MetaChip>
          <MetaChip :label="t('sshGateways.dialog.addresses')"><span class="font-mono">{{ gateway.source_addresses.join(', ') }}</span></MetaChip>
          <MetaChip v-if="gateway.version" :label="t('sshGateways.version')">{{ gateway.version }}</MetaChip>
          <MetaChip v-if="gateway.last_seen_at && stateOf(gateway) === 'offline'" :label="t('sshGateways.lastSeen')">{{ timeAgo(gateway.last_seen_at, locale) }}</MetaChip>
        </div>
        <CaCopyField v-if="gateway.host_public_key" :label="t('sshGateways.hostKey')" :value="gateway.host_public_key" />
      </CardContent>
    </Card>

    <SshCaKeys ref="caKeys" />

    <SshGatewayDialog v-model:open="dialogOpen" :gateway="editing" @saved="refresh()" @created="showToken" />
    <OnceSecretDialog v-model="secret" />

    <Dialog :open="!!deleting" @update:open="(open) => !open && (deleting = null)">
      <DialogContent class="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{{ t('sshGateways.deleteTitle', { name: deleting?.name ?? '' }) }}</DialogTitle>
          <DialogDescription>{{ t('sshGateways.deleteText') }}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" @click="deleting = null">{{ t('common.cancel') }}</Button>
          <Button variant="destructive" :loading="remove.busy" @click="remove()">{{ t('sshGateways.delete') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>
</template>
