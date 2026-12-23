<script setup lang="ts">
import { toast } from 'vue-sonner'

import type { SshCa } from '~/types/api'

/**
 * The SSH CA's key, which hosts trust so gateways can log in, and replacing it in two steps: a
 * new key is added and put on the hosts first, and signs only after someone switches to it. The
 * old one stays until it is removed, so switching back is possible.
 */
const { t } = useI18n()
const rpc = useRpc()

const { data: keys, refresh } = await useAsyncData('ssh-ca-keys', async () => (await rpc('ssh_cas.list')).data, { default: () => [] as SshCa[] })
const current = computed(() => keys.value.find((key) => key.role === 'current'))
const other = computed(() => keys.value.find((key) => key.role !== 'current'))
defineExpose({ refresh })

const origin = useRequestURL().origin
const hostCommand = computed(() => `sudo curl -fsSL ${origin}/api/pki/ssh/ca.pub -o ${SSH_CA_FILE}`)

const asking = ref<'add' | 'switch' | 'remove' | null>(null)
const add = useAction(async () => {
  await rpc('ssh_cas.create', {})
  toast.success(t('sshCaKeys.added'))
  asking.value = null
  await refresh()
})
const activate = useAction(async () => {
  if (!other.value) return
  await rpc('ssh_cas.update', { id: other.value.id, role: 'current' })
  toast.success(t('sshCaKeys.switched'))
  asking.value = null
  await refresh()
})
const remove = useAction(async () => {
  if (!other.value) return
  await rpc('ssh_cas.delete', { id: other.value.id })
  toast.success(t('sshCaKeys.removed'))
  asking.value = null
  await refresh()
})
const confirm = () => (asking.value === 'add' ? add() : asking.value === 'switch' ? activate() : remove())
const busy = computed(() => add.busy || activate.busy || remove.busy)
/** The words of the open question: they differ for a key that has signed before and one that has not. */
const wording = computed(() => (asking.value === 'add' ? 'add' : `${asking.value ?? 'switch'}.${other.value?.role === 'previous' ? 'previous' : 'next'}`))
</script>

<template>
  <Card v-if="current">
    <CardHeader>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-1.5">
          <CardTitle>{{ t('sshCaKeys.title') }}</CardTitle>
          <InfoTip :text="t('sshCaKeys.tip')" />
        </div>
        <Button v-if="!other && current.permissions.create" variant="outline" size="sm" @click="asking = 'add'">{{ t('sshCaKeys.add.button') }}</Button>
      </div>
    </CardHeader>
    <CardContent class="flex min-w-0 flex-col gap-4">
      <CaCopyField :label="other ? t('sshCaKeys.role.current') : t('sshCaKeys.publicKey')" :value="current.public_key" />
      <template v-if="other">
        <CaCopyField :label="t(`sshCaKeys.role.${other.role}`)" :value="other.public_key" />
        <Alert>
          <AlertDescription class="flex min-w-0 flex-col gap-3 text-foreground">
            <span>{{ t(`sshCaKeys.next.${other.role}`) }}</span>
            <CaCopyField v-if="other.role === 'next'" class="w-full" :label="t('sshCaKeys.hostCommand')" :value="hostCommand" />
          </AlertDescription>
        </Alert>
        <div v-if="other.permissions.update || other.permissions.delete" class="flex flex-wrap justify-end gap-2">
          <Button v-if="other.permissions.delete" variant="outline" class="text-destructive" @click="asking = 'remove'">{{ t(`sshCaKeys.remove.${other.role}.button`) }}</Button>
          <Button v-if="other.permissions.update" :variant="other.role === 'next' ? 'default' : 'outline'" @click="asking = 'switch'">{{ t(`sshCaKeys.switch.${other.role}.button`) }}</Button>
        </div>
      </template>
    </CardContent>

    <Dialog :open="!!asking" @update:open="(open) => !open && (asking = null)">
      <DialogContent class="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{{ t(`sshCaKeys.${wording}.title`) }}</DialogTitle>
          <DialogDescription>{{ t(`sshCaKeys.${wording}.text`) }}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" @click="asking = null">{{ t('common.cancel') }}</Button>
          <Button :variant="asking === 'remove' ? 'destructive' : 'default'" :loading="busy" @click="confirm()">{{ t(`sshCaKeys.${wording}.button`) }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </Card>
</template>
