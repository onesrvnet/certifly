<script setup lang="ts">
import { ArrowLeftRightIcon, ChevronRightIcon, CircleStopIcon, FolderSyncIcon, SquareTerminalIcon, TerminalIcon, Trash2Icon } from '@lucide/vue'
import type { Component } from 'vue'
import { toast } from 'vue-sonner'

import type { SshRecording } from '~/types/api'

/**
 * One SSH session. Admins watch its recordings, also while it runs. The details stand beside the
 * player on wide screens and above it on small ones.
 */
definePageMeta({ header: false })

const { t, te } = useI18n()
const rpc = useRpc()
const route = useRoute()
const auth = useAuthStore()

const REFRESH_MS = 5000

const id = computed(() => String(route.params.id))
const { data: session, error, refresh } = await useAsyncData(`ssh-session-${id.value}`, async () => {
  const res = await rpc('ssh_sessions.get', { id: id.value })
  auth.remember(res.data)
  return res.data
})
if (error.value || !session.value) throw pageError(error.value, t('errorPage.notFoundTitle'))

const title = computed(() => t('sshSessions.loginOnHost', { login: session.value!.login, host: session.value!.host.name }))
useHead({ title: () => title.value })

const canWatch = computed(() => auth.can('instance', 'read_ssh_recordings') && session.value!.recorded)
const { data: recordings, refresh: refreshRecordings } = await useAsyncData(
  `ssh-session-recordings-${id.value}`,
  async () => (canWatch.value ? (await rpc('ssh_recordings.list', { session_id: id.value })).data : []),
  { default: () => [] as SshRecording[] },
)
const pickedId = ref(recordings.value[0]?.id)
const picked = computed(() => recordings.value.find((r) => r.id === pickedId.value) ?? recordings.value[0])

const running = computed(() => session.value!.status === 'active')
const changing = computed(() => ['active', 'pending', 'approved'].includes(session.value!.status))
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  timer = setInterval(async () => {
    if (!changing.value || document.hidden) return
    await refresh()
    await refreshRecordings()
  }, REFRESH_MS)
})
onBeforeUnmount(() => clearInterval(timer))

const ICONS: Record<SshRecording['kind'], Component> = { shell: SquareTerminalIcon, command: TerminalIcon, sftp: FolderSyncIcon, port_forwarding: ArrowLeftRightIcon }
/** Whether someone who records the connection could read it once there are quantum computers. */
const keyExchange = computed(() => {
  const k = session.value!.key_exchange
  if (!k) return null
  const safe = k.client_quantum_safe && k.host_quantum_safe
  const sides = [!k.client_quantum_safe && t('sshSessions.detail.keyExchangeClient'), !k.host_quantum_safe && t('sshSessions.detail.keyExchangeHost')].filter((side) => !!side)
  const names = t('sshSessions.detail.keyExchangeNames', { client: k.client, host: k.host })
  return {
    label: t('sshSessions.detail.keyExchange'),
    value: safe ? t('sshSessions.detail.quantumSafe') : t('sshSessions.detail.notQuantumSafe'),
    info: [...sides, names].join(' '),
    warn: !safe,
  }
})
const facts = computed(() => {
  const s = session.value!
  const seconds = s.started_at && s.ended_at ? (new Date(s.ended_at).getTime() - new Date(s.started_at).getTime()) / 1000 : null
  const reason = s.end_reason && (te(`sshSessions.reason.${s.end_reason}`) ? t(`sshSessions.reason.${s.end_reason}`) : s.end_reason)
  return [
    { label: t('sshSessions.detail.user'), value: s.user && 'name' in s.user ? s.user.name : t('sshSessions.deletedUser') },
    { label: t('sshSessions.detail.host'), value: s.host.name, to: s.host.id && auth.can('instance', 'read_ssh_hosts') ? `/ssh/hosts/${s.host.id}` : undefined },
    { label: t('sshSessions.detail.login'), value: s.login },
    { label: t('sshSessions.detail.from'), value: s.source_ip },
    { label: t('sshSessions.detail.gateway'), value: s.gateway.name },
    { label: t('sshSessions.detail.key'), value: s.fingerprint, mono: true },
    { label: s.started_at ? t('sshSessions.detail.started') : t('sshSessions.detail.requested'), time: s.started_at ?? s.created_at },
    seconds !== null && { label: t('sshSessions.detail.duration'), value: clockLabel(seconds) },
    reason && { label: t('sshSessions.detail.reason'), value: reason },
    s.started_at && { label: t('sshSessions.detail.recorded'), value: s.recorded ? t('common.yes') : t('common.no') },
    keyExchange.value,
  ].filter((fact) => !!fact) as { label: string; value?: string; time?: string; to?: string; mono?: boolean; info?: string; warn?: boolean }[]
})

const endOpen = ref(false)
const end = useAction(async () => {
  session.value = (await rpc('ssh_sessions.end', { id: id.value })).data
  endOpen.value = false
  toast.success(t('sshSessions.detail.ending'))
})

const deleting = ref<SshRecording | null>(null)
const remove = useAction(async () => {
  if (!deleting.value) return
  await rpc('ssh_recordings.delete', { id: deleting.value.id })
  deleting.value = null
  toast.success(t('sshSessions.recordings.deleted'))
  await refreshRecordings()
})
</script>

<template>
  <div v-if="session">
    <PageHeader>
      <nav class="flex min-w-0 items-center gap-1.5" :aria-label="t('nav.sshSessions')">
        <NuxtLink to="/ssh/sessions" class="shrink-0 text-muted-foreground hover:text-foreground">{{ t('nav.sshSessions') }}</NuxtLink>
        <ChevronRightIcon class="size-3.5 shrink-0 text-muted-foreground" />
        <h1 class="truncate font-medium">{{ title }}</h1>
      </nav>
    </PageHeader>

    <div class="mx-auto flex w-full flex-col gap-6 p-4 md:p-10" :class="canWatch ? 'max-w-7xl' : 'max-w-3xl'">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex min-w-0 flex-wrap items-center gap-3">
          <h2 class="min-w-0 text-2xl font-semibold tracking-tight break-words">{{ title }}</h2>
          <SshSessionStatus :status="session.status" />
        </div>
        <Button v-if="changing && session.permissions.end" variant="destructive" :disabled="!!session.end_requested_at" @click="endOpen = true"><CircleStopIcon />{{ t('sshSessions.detail.end') }}</Button>
      </div>

      <div class="grid min-w-0 gap-6" :class="canWatch && 'xl:grid-cols-[minmax(0,1fr)_18rem]'">
        <Card class="min-w-0 self-start py-4" :class="canWatch && 'xl:order-last'">
          <CardContent>
            <dl class="grid gap-x-6 gap-y-3 text-sm" :class="canWatch ? 'grid-cols-2 md:grid-cols-3 xl:grid-cols-1' : 'sm:grid-cols-2'">
              <div v-for="fact in facts" :key="fact.label" class="min-w-0">
                <dt class="text-xs text-muted-foreground">{{ fact.label }}</dt>
                <dd :class="[fact.mono ? 'truncate font-mono text-xs leading-5' : 'break-words', fact.info && 'flex items-center gap-1', fact.warn && 'text-warning']" :title="fact.info ? undefined : fact.value">
                  <NuxtLink v-if="fact.to" :to="fact.to" class="text-primary underline-offset-4 hover:underline">{{ fact.value }}</NuxtLink>
                  <LocalTime v-else-if="fact.time" :value="fact.time" />
                  <template v-else>{{ fact.value }}</template>
                  <InfoTip v-if="fact.info" :text="fact.info" />
                </dd>
              </div>
            </dl>
          </CardContent>
        </Card>

        <div v-if="canWatch" class="flex min-w-0 flex-col gap-4">
          <SshReplay v-if="picked" :key="picked.id" :recording="picked" :live="running && !picked.finished_at" />
          <p v-else class="rounded-md border border-dashed px-4 py-16 text-center text-sm text-muted-foreground">{{ running ? t('sshSessions.recordings.waiting') : t('sshSessions.recordings.empty') }}</p>

          <ul v-if="recordings.length" class="divide-y overflow-hidden rounded-md border" :aria-label="t('sshSessions.recordings.title')">
            <li v-for="recording in recordings" :key="recording.id" class="flex items-center gap-1 pr-2" :class="recording.id === picked?.id && 'bg-accent'">
              <button type="button" class="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2.5 text-left text-sm hover:bg-accent/50 focus-visible:bg-accent/50 focus-visible:outline-none" :aria-pressed="recording.id === picked?.id" @click="pickedId = recording.id">
                <component :is="ICONS[recording.kind]" class="size-4 shrink-0 text-muted-foreground" />
                <span class="flex-1 font-medium">{{ t(`sshSessions.recordings.kind.${recording.kind}`) }}</span>
                <span class="text-xs text-muted-foreground"><LocalTime :value="recording.created_at" :format="{ timeStyle: 'medium' }" /></span>
              </button>
              <Button v-if="recording.permissions.delete" variant="ghost" size="icon-sm" class="text-destructive" :aria-label="t('sshSessions.recordings.delete')" :title="t('sshSessions.recordings.delete')" @click="deleting = recording"><Trash2Icon /></Button>
            </li>
          </ul>
        </div>
      </div>
    </div>

    <Dialog v-model:open="endOpen">
      <DialogContent class="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{{ t('sshSessions.detail.endTitle') }}</DialogTitle>
          <DialogDescription>{{ t('sshSessions.detail.endText') }}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" @click="endOpen = false">{{ t('common.cancel') }}</Button>
          <Button variant="destructive" :loading="end.busy" @click="end()">{{ t('sshSessions.detail.end') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <Dialog :open="!!deleting" @update:open="(open) => !open && (deleting = null)">
      <DialogContent class="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{{ t('sshSessions.recordings.deleteTitle') }}</DialogTitle>
          <DialogDescription>{{ t('sshSessions.recordings.deleteText') }}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" @click="deleting = null">{{ t('common.cancel') }}</Button>
          <Button variant="destructive" :loading="remove.busy" @click="remove()">{{ t('sshSessions.recordings.delete') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>
</template>
