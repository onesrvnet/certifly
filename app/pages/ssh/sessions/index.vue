<script setup lang="ts">
import { ListFilterIcon, SquareTerminalIcon, XIcon } from '@lucide/vue'

import type { Person, RpcInput, SshSession } from '~/types/api'

/** SSH sessions through the gateways, newest first: one's own, for admins everyone's. */
definePageMeta({ titleKey: 'nav.sshSessions' })

const { t } = useI18n()
const rpc = useRpc()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

useHead({ title: () => t('nav.sshSessions') })

type Status = NonNullable<RpcInput['ssh_sessions.list']['status']>
const PAGE_SIZE = 50
const ALL = 'all'
const STATUSES: Status[] = ['active', 'ended', 'pending', 'denied']

const everyone = computed(() => auth.can('instance', 'read_all_ssh_sessions'))
const status = ref<string>(STATUSES.includes(route.query.status as Status) ? (route.query.status as string) : ALL)
const person = ref<Person | null>(null)
const pager = useCursorPages(PAGE_SIZE)

watch([status, person], () => pager.reset())
watch(status, (value) => router.replace({ query: value === ALL ? {} : { status: value } }))

const { data, status: loading } = await useLazyAsyncData(
  'ssh-sessions',
  async () => {
    const res = await rpc('ssh_sessions.list', { status: status.value === ALL ? undefined : (status.value as Status), user_id: person.value?.id, cursor: pager.cursor.value, limit: PAGE_SIZE })
    auth.remember(res.data)
    return res
  },
  { watch: [status, person, pager.cursor] },
)
const rows = computed<SshSession[]>(() => data.value?.data ?? [])
const hasFilter = computed(() => status.value !== ALL || !!person.value)
const userName = (session: SshSession) => (session.user && 'name' in session.user ? session.user.name : t('sshSessions.deletedUser'))
const length = (session: SshSession) => (session.started_at && session.ended_at ? clockLabel((new Date(session.ended_at).getTime() - new Date(session.started_at).getTime()) / 1000) : null)
</script>

<template>
  <div class="mx-auto flex w-full max-w-5xl flex-col gap-6 p-4 md:p-10">
    <div class="flex flex-wrap items-center gap-2">
      <PersonPicker v-if="everyone" v-model="person" class="w-full sm:w-64" :placeholder="t('sshSessions.everyone')" clearable />
      <DropdownMenu>
        <DropdownMenuTrigger as-child>
          <Button variant="outline"><ListFilterIcon />{{ t('sshSessions.filters.status') }}</Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" class="w-48">
          <DropdownMenuRadioGroup v-model="status">
            <DropdownMenuRadioItem :value="ALL">{{ t('sshSessions.filters.all') }}</DropdownMenuRadioItem>
            <DropdownMenuRadioItem v-for="s in STATUSES" :key="s" :value="s">{{ t(`sshSessions.status.${s}`) }}</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      <span v-if="status !== ALL" class="inline-flex items-center gap-1.5 rounded-full border py-0.5 pr-1 pl-2.5 text-xs">
        <span class="text-muted-foreground">{{ t('sshSessions.filters.status') }}</span>
        <span class="font-medium">{{ t(`sshSessions.status.${status}`) }}</span>
        <button type="button" class="rounded-full p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground" :aria-label="t('sshSessions.filters.remove')" @click="status = ALL"><XIcon class="size-3" /></button>
      </span>
    </div>

    <div v-if="loading === 'pending' && !rows.length" class="flex flex-col gap-2">
      <Skeleton v-for="i in 3" :key="i" class="h-12 w-full" />
    </div>

    <div v-else-if="!rows.length && !hasFilter && pager.index.value === 0" class="flex flex-col items-center gap-3 rounded-lg border border-dashed px-6 py-16 text-center">
      <span class="flex size-12 items-center justify-center rounded-full bg-brand-soft text-primary"><SquareTerminalIcon class="size-6" /></span>
      <h3 class="text-lg font-medium">{{ t('sshSessions.empty') }}</h3>
      <p class="max-w-md text-sm text-muted-foreground">{{ t('sshSessions.emptyHint') }}</p>
    </div>

    <p v-else-if="!rows.length" class="rounded-md border px-4 py-10 text-center text-sm text-muted-foreground">{{ t('sshSessions.noMatches') }}</p>

    <ul v-else class="divide-y overflow-hidden rounded-md border">
      <li v-for="session in rows" :key="session.id">
        <NuxtLink :to="`/ssh/sessions/${session.id}`" class="flex flex-wrap items-center gap-x-3 gap-y-1.5 p-3 hover:bg-accent/50 focus-visible:bg-accent/50 focus-visible:outline-none sm:px-4">
          <span class="flex min-w-0 flex-1 basis-full flex-wrap items-center gap-x-2 gap-y-1 sm:basis-0">
            <span class="truncate font-medium">{{ t('sshSessions.loginOnHost', { login: session.login, host: session.host.name }) }}</span>
            <SshSessionStatus :status="session.status" />
          </span>
          <span class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
            <span v-if="everyone">{{ userName(session) }}</span>
            <span v-if="length(session)">{{ length(session) }}</span>
            <LocalTime :value="session.started_at ?? session.created_at" />
          </span>
        </NuxtLink>
      </li>
    </ul>

    <div v-if="pager.index.value > 0 || data?.next_cursor" class="flex items-center justify-between text-sm text-muted-foreground">
      <span>{{ t('common.pageRange', { from: pager.offset.value + 1, to: pager.offset.value + rows.length }) }}</span>
      <div class="flex gap-2">
        <Button variant="outline" size="sm" :disabled="pager.index.value === 0" @click="pager.previous()">{{ t('common.previous') }}</Button>
        <Button variant="outline" size="sm" :disabled="!data?.next_cursor" @click="pager.next(data?.next_cursor)">{{ t('common.next') }}</Button>
      </div>
    </div>
  </div>
</template>
