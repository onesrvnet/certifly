<script setup lang="ts">
import type { SshGateway } from '~/types/api'

/**
 * Everything a host group sets, in three cards: general (name, slug, host names), gateway (which
 * one, how long an approval counts, recording) and access (keys, terminal, forwarding, forced
 * command, addresses). Messages for fields the server refused show next to those fields.
 */
const form = defineModel<HostGroupFormState>({ required: true })
const props = defineProps<{
  mode: 'create' | 'edit'
  errors?: Partial<Record<HostGroupField, string>>
  problems?: string[]
  disabled?: boolean
}>()
const { t } = useI18n()
const rpc = useRpc()

const NO_GATEWAY = 'none'
const { data: gateways } = await useAsyncData('ssh-host-group-gateways', async () => (await rpc('ssh_gateways.list', { limit: 200 })).data, { default: () => [] as SshGateway[] })
const gatewayId = computed({ get: () => form.value.gateway_id || NO_GATEWAY, set: (value: string) => (form.value.gateway_id = value === NO_GATEWAY ? '' : value) })

const error = (field: HostGroupField) => props.errors?.[field]

// The slug follows the name on create until someone edits it.
const slugEdited = ref(false)
watch(
  () => form.value.name,
  (name) => {
    if (props.mode === 'create' && !slugEdited.value) form.value.slug = slugify(name)
  },
)

const EXTENSIONS = [
  { value: 'permit-pty', label: 'ssh.extensions.pty' },
  { value: 'permit-port-forwarding', label: 'ssh.extensions.port' },
] as const
const setExtension = (value: string, on: boolean | 'indeterminate') => {
  const rest = form.value.user_extensions.filter((e) => e !== value)
  form.value.user_extensions = on === true ? [...rest, value].sort() : rest
}

const PATTERN = /^(\*\*?\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/
const checkPattern = (value: string) => (PATTERN.test(value) ? null : t('sshHostGroups.form.invalidPattern'))
const checkAddress = (value: string) => (/^[0-9a-f:.]+(\/\d{1,3})?$/i.test(value) ? null : t('sshHostGroups.form.invalidAddress'))
</script>

<template>
  <div class="flex flex-col gap-6">
    <FormCard :title="t('sshHostGroups.form.sections.general')">
      <FieldGroup>
        <Field>
          <FieldLabel for="hg-name">{{ t('sshHostGroups.form.name') }}</FieldLabel>
          <Input id="hg-name" v-model="form.name" maxlength="100" required :disabled="disabled" :placeholder="t('sshHostGroups.form.namePlaceholder')" />
        </Field>
        <Field :data-invalid="!!error('slug') || undefined">
          <div class="flex items-center gap-1.5">
            <FieldLabel for="hg-slug">{{ t('sshHostGroups.form.slug') }}</FieldLabel>
            <InfoTip :text="t('sshHostGroups.form.slugTip')" />
          </div>
          <Input id="hg-slug" v-model="form.slug" maxlength="64" required :disabled="disabled || mode === 'edit'" pattern="[a-z0-9](?:[a-z0-9\-]{0,62}[a-z0-9])?" class="font-mono" @input="slugEdited = true" />
          <FieldError v-if="error('slug')">{{ error('slug') }}</FieldError>
        </Field>
        <ChipInput
          id="hg-patterns"
          v-model="form.host_patterns"
          :label="t('sshHostGroups.form.hostNames')"
          :info="t('sshHostGroups.form.hostNamesTip')"
          :placeholder="t('sshHostGroups.form.hostNamesPlaceholder')"
          :error="error('host_patterns')"
          :problems="problems"
          :check="checkPattern"
          :disabled="disabled"
          lowercase
          mono
        />
      </FieldGroup>
    </FormCard>

    <FormCard :title="t('sshHostGroups.form.sections.gateway')">
      <FieldGroup>
        <Field>
          <div class="flex items-center gap-1.5">
            <FieldLabel for="hg-gateway">{{ t('sshHostGroups.form.gateway') }}</FieldLabel>
            <InfoTip :text="t('sshHostGroups.form.gatewayTip')" />
          </div>
          <Select v-model="gatewayId" :disabled="disabled">
            <SelectTrigger id="hg-gateway" class="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem :value="NO_GATEWAY">{{ t('sshHostGroups.form.noGateway') }}</SelectItem>
              <SelectItem v-for="gateway in gateways" :key="gateway.id" :value="gateway.id">{{ gateway.name }}</SelectItem>
            </SelectContent>
          </Select>
        </Field>
        <Field>
          <div class="flex items-center gap-1.5">
            <FieldLabel for="hg-approval">{{ t('sshHostGroups.form.approval') }}</FieldLabel>
            <InfoTip :text="t('sshHostGroups.form.approvalTip')" />
          </div>
          <div class="flex items-center gap-2">
            <Input id="hg-approval" v-model.number="form.approval_hours" type="number" min="0" max="24" step="any" required :disabled="disabled" class="w-28" />
            <span class="text-sm text-muted-foreground">{{ t('ssh.units.hours') }}</span>
          </div>
        </Field>
        <div class="flex items-center gap-1.5">
          <Label for="hg-record" class="font-normal">
            <Checkbox id="hg-record" v-model="form.record_sessions" :disabled="disabled" />
            {{ t('sshHostGroups.form.record') }}
          </Label>
          <InfoTip :text="t('sshHostGroups.form.recordTip')" />
        </div>
      </FieldGroup>
    </FormCard>

    <FormCard :title="t('sshHostGroups.form.sections.access')">
      <FieldGroup>
        <Field>
          <div class="flex items-center gap-1.5">
            <FieldLabel>{{ t('sshHostGroups.form.keyPolicy') }}</FieldLabel>
            <InfoTip :text="t('sshHostGroups.form.keyPolicyTip')" />
          </div>
          <RadioGroup v-model="form.key_policy" :disabled="disabled" class="gap-2">
            <Label v-for="policy in SSH_KEY_POLICIES" :key="policy" :for="`hg-key-${policy}`" class="font-normal">
              <RadioGroupItem :id="`hg-key-${policy}`" :value="policy" />
              {{ t(`ssh.keyPolicy.option.${policy}`) }}
            </Label>
          </RadioGroup>
        </Field>

        <Field>
          <FieldLabel>{{ t('sshHostGroups.form.allow') }}</FieldLabel>
          <div class="grid gap-2 sm:grid-cols-2">
            <Label v-for="option in EXTENSIONS" :key="option.value" class="font-normal">
              <Checkbox :model-value="form.user_extensions.includes(option.value)" :disabled="disabled" @update:model-value="setExtension(option.value, $event)" />
              {{ t(option.label) }}
            </Label>
          </div>
        </Field>

        <Field :data-invalid="!!error('force_command') || undefined">
          <div class="flex items-center gap-1.5">
            <FieldLabel for="hg-command">{{ t('sshHostGroups.form.forceCommand') }}</FieldLabel>
            <InfoTip :text="t('sshHostGroups.form.forceCommandTip')" />
          </div>
          <Input id="hg-command" v-model="form.force_command" maxlength="1024" :disabled="disabled" class="font-mono" autocomplete="off" spellcheck="false" />
          <FieldError v-if="error('force_command')">{{ error('force_command') }}</FieldError>
        </Field>

        <ChipInput
          id="hg-source"
          v-model="form.source_address"
          :label="t('sshHostGroups.form.sourceAddress')"
          :info="t('sshHostGroups.form.sourceAddressTip')"
          :placeholder="t('sshHostGroups.form.sourceAddressPlaceholder')"
          :error="error('source_address')"
          :check="checkAddress"
          :disabled="disabled"
          mono
        />
      </FieldGroup>
    </FormCard>
  </div>
</template>
