<script setup lang="ts">
import { CircleCheckIcon, CircleXIcon, TriangleAlertIcon } from '@lucide/vue'

/**
 * Approves an SSH session that waits at a gateway: shows the host, the login, where the connection
 * comes from and the code the terminal printed, and approves (with a fresh confirmation) or denies.
 */
definePageMeta({ layout: 'auth', titleKey: 'sshSessionApproval.title' })

const { t } = useI18n()
const rpc = useRpc()
const route = useRoute()

useHead({ title: () => t('sshSessionApproval.title') })

const id = computed(() => String(route.params.id))
const { data: request, error } = await useAsyncData(`ssh-session-request-${id.value}`, async () => (await rpc('ssh_session_requests.get', { id: id.value })).data)
// An expired or unknown request is a 404: the page says so instead of showing an error page.
if (error.value && errorStatus(error.value) !== 404) throw pageError(error.value, t('errorPage.notFoundTitle'))

/** What the person has done here: nothing yet, or approved or denied. */
const outcome = ref<'approved' | 'denied' | null>(null)
const state = computed(() => outcome.value ?? (request.value && request.value.status !== 'pending' ? (request.value.status === 'denied' ? 'denied' : 'approved') : null))

const approve = useAction(async () => {
  await rpc('ssh_session_requests.approve', { id: id.value })
  outcome.value = 'approved'
  closeTabSoon()
})
const deny = useAction(async () => {
  await rpc('ssh_session_requests.deny', { id: id.value })
  outcome.value = 'denied'
})
</script>

<template>
  <Card v-if="!request">
    <CardHeader>
      <CardTitle class="flex items-center gap-2"><TriangleAlertIcon class="size-5 text-warning" />{{ t('sshSessionApproval.expiredTitle') }}</CardTitle>
    </CardHeader>
    <CardContent>
      <Button as-child variant="outline"><NuxtLink to="/">{{ t('errorPage.goHome') }}</NuxtLink></Button>
    </CardContent>
  </Card>

  <Card v-else-if="state">
    <CardHeader>
      <CardTitle class="flex items-center gap-2">
        <CircleCheckIcon v-if="state === 'approved'" class="size-5 text-success" />
        <CircleXIcon v-else class="size-5 text-muted-foreground" />
        {{ t(`sshSessionApproval.${state}Title`) }}
      </CardTitle>
    </CardHeader>
    <CardContent class="flex flex-col gap-4">
      <p class="text-sm text-muted-foreground">{{ t('sshSessionApproval.closeTab') }}</p>
      <Button as-child variant="outline" class="self-start"><NuxtLink to="/">{{ t('errorPage.goHome') }}</NuxtLink></Button>
    </CardContent>
  </Card>

  <Card v-else>
    <CardHeader>
      <CardTitle>{{ t('sshSessionApproval.title') }}</CardTitle>
    </CardHeader>
    <CardContent class="flex flex-col gap-6">
      <dl class="flex flex-col gap-3 text-sm">
        <div class="flex items-center justify-between gap-4">
          <dt class="shrink-0 text-muted-foreground">{{ t('sshSessionApproval.host') }}</dt>
          <dd class="min-w-0 font-medium break-all text-right">{{ request.host.name }}</dd>
        </div>
        <div class="flex items-center justify-between gap-4">
          <dt class="shrink-0 text-muted-foreground">{{ t('sshSessionApproval.login') }}</dt>
          <dd class="min-w-0 font-medium break-all text-right">{{ request.login }}</dd>
        </div>
        <div class="flex items-center justify-between gap-4">
          <dt class="shrink-0 text-muted-foreground">{{ t('sshSessionApproval.from') }}</dt>
          <dd class="min-w-0 font-medium break-all text-right">{{ request.source_ip }}</dd>
        </div>
        <div class="flex items-center justify-between gap-4">
          <dt class="shrink-0 text-muted-foreground">{{ t('sshSessionApproval.code') }}</dt>
          <dd class="font-mono text-lg font-semibold tracking-widest">{{ request.user_code }}</dd>
        </div>
      </dl>
      <div class="flex justify-end gap-2">
        <Button variant="outline" :loading="deny.busy" :disabled="approve.busy" @click="deny()">{{ t('sshSessionApproval.deny') }}</Button>
        <Button :loading="approve.busy" :disabled="deny.busy" @click="approve()">{{ t('sshSessionApproval.approve') }}</Button>
      </div>
      <!-- This layout has no re-authentication dialog of its own; approving asks for one. -->
      <ReauthDialog />
    </CardContent>
  </Card>
</template>
