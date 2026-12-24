<script setup lang="ts">
import { KeyRoundIcon } from '@lucide/vue'
import { toast } from 'vue-sonner'

import type { SshUserKey } from '~/types/api'

/**
 * Ordinary SSH keys that sign in to the gateways, with revoke and restore. Without `user` it
 * lists the signed-in person's own and can add one; admins pass a person to manage theirs.
 */
const props = defineProps<{ user?: { id: string; name: string } }>()
const adding = defineModel<boolean>('adding', { default: false })

const { t, d, locale } = useI18n()
const rpc = useRpc()
const errorMessage = useErrorMessage()

// Not awaited: the list also opens in a dialog, after the page has rendered.
const { data: keys, status, refresh } = useAsyncData(
  `ssh-user-keys-${props.user?.id ?? 'own'}`,
  async () => (await rpc('ssh_user_keys.list', props.user ? { user_id: props.user.id } : {})).data,
  { default: () => [] as SshUserKey[] },
)
const day = (iso: string) => d(new Date(iso), { dateStyle: 'medium' })

/** Otherwise the info icon gets the focus and opens its tooltip. */
function focusKey(event: Event) {
  event.preventDefault()
  document.getElementById('user-key')?.focus()
}

const name = ref('')
const publicKey = ref('')
const formError = ref('')
watch(adding, () => {
  name.value = ''
  publicKey.value = ''
  formError.value = ''
})
// The comment of a key usually names the machine.
watch(publicKey, (value) => {
  const comment = value.trim().split(/\s+/).slice(2).join(' ')
  if (!name.value && comment) name.value = comment.slice(0, 100)
})
const add = useAction(async () => {
  formError.value = ''
  try {
    await rpc('ssh_user_keys.create', { name: name.value.trim(), public_key: publicKey.value.trim() })
    adding.value = false
    toast.success(t('sshUserKeys.added'))
    await refresh()
  } catch (error) {
    if (!(error instanceof RpcError) || (error.status !== 400 && error.status !== 409)) throw error
    formError.value = errorMessage(error)
  }
})

const revoking = ref<SshUserKey | null>(null)
const revokeLink = props.user ? null : useRevokeLink(keys, (key) => (revoking.value = key))
const revoke = useAction(async () => {
  const key = revoking.value
  if (!key) return
  await rpc('ssh_user_keys.revoke', { id: key.id })
  revoking.value = null
  toast.success(t('sshUserKeys.revokedToast'))
  revokeLink?.finish(key.id)
  await refresh()
})
const restore = useAction(async (key: SshUserKey) => {
  await rpc('ssh_user_keys.restore', { id: key.id })
  toast.success(t('sshUserKeys.restoredToast'))
  await refresh()
})
</script>

<template>
  <ul v-if="keys.length" class="flex flex-col divide-y rounded-md border">
    <li v-for="key in keys" :key="key.id" class="flex flex-wrap items-center gap-3 px-4 py-3">
      <KeyRoundIcon class="size-5 shrink-0" :class="key.revoked_at ? 'text-muted-foreground/50' : 'text-muted-foreground'" />
      <div class="flex min-w-40 flex-1 flex-col gap-0.5">
        <span class="flex flex-wrap items-center gap-2 text-sm font-medium" :class="key.revoked_at && 'text-muted-foreground'">
          <span class="truncate">{{ key.name }}</span>
          <Badge v-if="key.revoked_at" variant="outline" class="border-danger/30 bg-danger-soft text-danger">{{ t('sshSecurityKeys.revoked') }}</Badge>
        </span>
        <span class="flex flex-wrap gap-x-4 text-xs text-muted-foreground">
          <span class="font-mono" :title="key.fingerprint">{{ shortFingerprint(key.fingerprint) }}</span>
          <span v-if="key.revoked_at">{{ t('sshUserKeys.revokedOn', { date: day(key.revoked_at) }) }}</span>
          <template v-else>
            <span>{{ t('sshUserKeys.addedOn', { date: day(key.created_at) }) }}</span>
            <span>{{ key.last_used_at ? t('sshSecurityKeys.lastUsed', { time: timeAgo(key.last_used_at, locale) }) : t('sshSecurityKeys.neverUsed') }}</span>
          </template>
        </span>
      </div>
      <Button v-if="key.permissions.revoke" variant="outline" size="sm" @click="revoking = key">{{ t('sshSecurityKeys.revoke') }}</Button>
      <Button v-if="key.permissions.restore" variant="outline" size="sm" :loading="restore.busy" @click="restore(key)">{{ t('sshSecurityKeys.restore') }}</Button>
    </li>
  </ul>
  <div v-else-if="status === 'pending'" class="h-20 animate-pulse rounded-md border bg-muted/40" />
  <p v-else class="rounded-md border border-dashed px-4 py-8 text-center text-sm text-muted-foreground">
    {{ props.user ? t('sshUserKeys.emptyUser', { name: props.user.name }) : t('sshUserKeys.empty') }}
  </p>

  <Dialog v-model:open="adding">
    <DialogContent class="sm:max-w-lg" @open-auto-focus="focusKey">
      <DialogHeader>
        <DialogTitle>{{ t('sshUserKeys.add') }}</DialogTitle>
        <DialogDescription class="sr-only">{{ t('sshUserKeys.title') }}</DialogDescription>
      </DialogHeader>
      <form class="flex min-w-0 flex-col gap-4" @submit.prevent="add()">
        <FieldGroup>
          <Field>
            <div class="flex items-center gap-1.5">
              <FieldLabel for="user-key">{{ t('sshUserKeys.publicKey') }}</FieldLabel>
              <InfoTip :text="t('sshUserKeys.publicKeyTip')" />
            </div>
            <Textarea id="user-key" v-model="publicKey" rows="4" required spellcheck="false" autocomplete="off" class="font-mono text-xs break-all" :placeholder="t('sshUserKeys.publicKeyPlaceholder')" />
          </Field>
          <Field>
            <FieldLabel for="user-key-name">{{ t('sshSecurityKeys.name') }}</FieldLabel>
            <Input id="user-key-name" v-model="name" maxlength="100" required :placeholder="t('sshUserKeys.namePlaceholder')" />
          </Field>
          <p v-if="formError" class="text-sm text-destructive" role="alert">{{ formError }}</p>
        </FieldGroup>
        <DialogFooter>
          <Button type="button" variant="outline" @click="adding = false">{{ t('common.cancel') }}</Button>
          <Button type="submit" :loading="add.busy" :disabled="!name.trim() || !publicKey.trim()">{{ t('sshUserKeys.add') }}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>

  <Dialog :open="!!revoking" @update:open="(open) => !open && (revoking = null)">
    <DialogContent class="sm:max-w-md">
      <DialogHeader>
        <DialogTitle>{{ t('sshSecurityKeys.revokeTitle', { name: revoking?.name ?? '' }) }}</DialogTitle>
        <DialogDescription>{{ t('sshUserKeys.revokeText') }}</DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="outline" @click="revoking = null">{{ t('common.cancel') }}</Button>
        <Button variant="destructive" :loading="revoke.busy" @click="revoke()">{{ t('sshSecurityKeys.revokeConfirm') }}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
