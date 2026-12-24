<script setup lang="ts">
import type { SshHost } from '~/types/api'

/** The rows of a host list: name, host group and when somebody last logged in through a gateway. */
defineProps<{ hosts: SshHost[]; showGroup?: boolean }>()
const { t, locale } = useI18n()
</script>

<template>
  <ul class="divide-y overflow-hidden rounded-md border">
    <li v-for="host in hosts" :key="host.id">
      <NuxtLink :to="`/ssh/hosts/${host.id}`" class="flex flex-wrap items-center gap-x-3 gap-y-1.5 p-3 hover:bg-accent/50 focus-visible:bg-accent/50 focus-visible:outline-none sm:px-4">
        <span class="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
          <span class="truncate font-medium">{{ host.name }}</span>
          <Badge v-if="showGroup" variant="outline" class="text-muted-foreground">{{ host.host_group.name }}</Badge>
        </span>
        <span class="shrink-0 text-xs text-muted-foreground">{{ host.last_session_at ? t('sshHosts.row.lastSession', { time: timeAgo(host.last_session_at, locale) }) : t('sshHosts.row.noSession') }}</span>
      </NuxtLink>
    </li>
  </ul>
</template>
