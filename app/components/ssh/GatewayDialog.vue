<script setup lang="ts">
import { toast } from 'vue-sonner'

import type { SshGateway } from '~/types/api'

/** Add or edit an SSH gateway. A new one comes with a setup token, which `created` hands over once. */
const open = defineModel<boolean>('open', { default: false })
const props = defineProps<{ gateway: SshGateway | null }>()
const emit = defineEmits<{ saved: []; created: [gateway: SshGateway, token: string] }>()
const { t } = useI18n()
const rpc = useRpc()
const errorMessage = useErrorMessage()

const name = ref('')
const host = ref('')
const port = ref<number | string>(2222)
const addresses = ref<string[]>([])
const formError = ref('')

watch(open, (isOpen) => {
  if (!isOpen) return
  formError.value = ''
  name.value = props.gateway?.name ?? ''
  host.value = props.gateway?.public_host ?? ''
  port.value = props.gateway?.public_port ?? 2222
  addresses.value = [...(props.gateway?.source_addresses ?? [])]
})
const checkAddress = (value: string) => (/^[0-9a-f:.]+(\/\d{1,3})?$/i.test(value) ? null : t('sshHostGroups.form.invalidAddress'))
const ready = computed(() => !!name.value.trim() && !!host.value.trim() && Number.isInteger(Number(port.value)) && addresses.value.length > 0)

const submit = useAction(async () => {
  formError.value = ''
  const input = { name: name.value.trim(), public_host: host.value.trim(), public_port: Number(port.value), source_addresses: addresses.value }
  try {
    if (props.gateway) {
      await rpc('ssh_gateways.update', { id: props.gateway.id, ...input })
      toast.success(t('common.saved'))
      emit('saved')
    } else {
      const { data } = await rpc('ssh_gateways.create', input)
      emit('created', data, data.setup_token ?? '')
    }
    open.value = false
  } catch (error) {
    if (!(error instanceof RpcError) || (error.status !== 400 && error.status !== 409)) throw error
    formError.value = errorMessage(error)
  }
})
</script>

<template>
  <Dialog v-model:open="open">
    <DialogScrollContent class="sm:max-w-lg">
      <DialogHeader>
        <DialogTitle>{{ gateway ? t('sshGateways.dialog.editTitle') : t('sshGateways.add') }}</DialogTitle>
        <DialogDescription class="sr-only">{{ t('nav.sshGateways') }}</DialogDescription>
      </DialogHeader>
      <form class="flex min-w-0 flex-col gap-4" @submit.prevent="submit()">
        <FieldGroup>
          <Field>
            <FieldLabel for="gateway-name">{{ t('sshGateways.dialog.name') }}</FieldLabel>
            <Input id="gateway-name" v-model="name" maxlength="100" required :placeholder="t('sshGateways.dialog.namePlaceholder')" />
          </Field>
          <div class="grid gap-4 sm:grid-cols-[1fr_7rem]">
            <Field>
              <div class="flex items-center gap-1.5">
                <FieldLabel for="gateway-host">{{ t('sshGateways.dialog.host') }}</FieldLabel>
                <InfoTip :text="t('sshGateways.dialog.hostTip')" />
              </div>
              <Input id="gateway-host" v-model="host" maxlength="253" required class="font-mono" autocomplete="off" spellcheck="false" placeholder="ssh.example.com" />
            </Field>
            <Field>
              <FieldLabel for="gateway-port">{{ t('sshGateways.dialog.port') }}</FieldLabel>
              <Input id="gateway-port" v-model="port" type="number" min="1" max="65535" required />
            </Field>
          </div>
          <ChipInput
            id="gateway-addresses"
            v-model="addresses"
            :label="t('sshGateways.dialog.addresses')"
            :info="t('sshGateways.dialog.addressesTip')"
            placeholder="10.0.0.5"
            :check="checkAddress"
            mono
          />
          <p v-if="formError" class="text-sm text-destructive" role="alert">{{ formError }}</p>
        </FieldGroup>
        <DialogFooter>
          <Button type="button" variant="outline" @click="open = false">{{ t('common.cancel') }}</Button>
          <Button type="submit" :loading="submit.busy" :disabled="!ready">{{ gateway ? t('common.save') : t('sshGateways.add') }}</Button>
        </DialogFooter>
      </form>
    </DialogScrollContent>
  </Dialog>
</template>
