<script setup lang="ts">
import type { SshSession } from '~/types/api'

/** The state of an SSH session as a badge. */
defineProps<{ status: SshSession['status'] }>()
const { t } = useI18n()

const STYLE: Record<SshSession['status'], string> = {
  active: 'border-success/30 bg-success-soft text-success',
  pending: 'border-warning/30 bg-warning-soft text-warning',
  approved: 'border-info/30 bg-info-soft text-info',
  denied: 'border-danger/30 bg-danger-soft text-danger',
  ended: 'text-muted-foreground',
  expired: 'text-muted-foreground',
}
</script>

<template>
  <Badge variant="outline" :class="STYLE[status]">{{ t(`sshSessions.status.${status}`) }}</Badge>
</template>
