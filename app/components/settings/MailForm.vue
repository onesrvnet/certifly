<script setup lang="ts">
import { TriangleAlertIcon } from '@lucide/vue'
import { toast } from 'vue-sonner'

import { RpcError } from '~/composables/useRpc'
import type { MailSettings, SmtpInput, SmtpSecurity } from '~/types/api'

/**
 * The mail server's fields with "Save" and "Send test". Saving signs in to the server first, so a
 * typo cannot stop sign-in codes. Used in the settings and while setting up certifly.
 */
const props = defineProps<{ settings: MailSettings }>()
const emit = defineEmits<{ saved: [settings: MailSettings] }>()

const { t } = useI18n()
const rpc = useRpc()
const auth = useAuthStore()
const errorMessage = useErrorMessage()

const SECURITIES: SmtpSecurity[] = ['starttls', 'tls', 'none']
const USUAL_PORTS: Record<SmtpSecurity, number> = { starttls: 587, tls: 465, none: 25 }

const fromServer = () => {
  const smtp = props.settings?.smtp
  return {
    host: smtp?.host ?? '',
    port: (smtp?.port ?? USUAL_PORTS.starttls) as number | string,
    security: (smtp?.security ?? 'starttls') as SmtpSecurity,
    username: smtp?.username ?? '',
    password: '',
    from_name: smtp?.from_name ?? 'certifly',
    from_address: smtp?.from_address ?? '',
  }
}
const form = ref(fromServer())

const readOnly = computed(() => props.settings?.source === 'env')
const canUpdate = computed(() => auth.can('instance', 'update_settings') && !readOnly.value)
const dirty = computed(() => JSON.stringify(form.value) !== JSON.stringify(fromServer()))
const complete = computed(() => !!form.value.host.trim() && !!form.value.from_address.trim() && Number.isInteger(form.value.port))
/** The stored password still applies: same server and user as saved. */
const passwordKept = computed(() => {
  const smtp = props.settings?.smtp
  const { host, port, security, username } = form.value
  return !!smtp?.has_password && smtp.host === host.trim().toLowerCase() && smtp.port === port && smtp.security === security && smtp.username === username.trim()
})

/** Move the port along with the encryption, unless someone chose their own. */
function setSecurity(value: unknown) {
  if (form.value.port === USUAL_PORTS[form.value.security]) form.value.port = USUAL_PORTS[value as SmtpSecurity]
  form.value.security = value as SmtpSecurity
}

const input = (): SmtpInput => ({
  host: form.value.host.trim(),
  port: Number(form.value.port),
  security: form.value.security,
  username: form.value.username.trim() || null,
  ...(form.value.password ? { password: form.value.password } : {}),
  from_name: form.value.from_name.trim(),
  from_address: form.value.from_address.trim(),
})

/** What went wrong last, shown on the page: the mail server's own answer is too long for a toast. */
const failure = ref<{ message: string; answer: string | null } | null>(null)
async function showingFailure(run: () => Promise<void>) {
  failure.value = null
  try {
    await run()
  } catch (error) {
    if (isReauthRequired(error) || !(error instanceof RpcError) || !error.code.startsWith('mail_')) throw error
    failure.value = { message: errorMessage(error), answer: typeof error.details?.answer === 'string' ? error.details.answer : null }
  }
}

const save = useAction(() =>
  showingFailure(async () => {
    const saved = (await rpc('mail_settings.update', input())).data
    toast.success(t('settings.email.saved'))
    emit('saved', saved)
  }),
)
const sendTest = useAction(() =>
  showingFailure(async () => {
    const { to } = (await rpc('mail_tests.create', readOnly.value || !dirty.value ? {} : { smtp: input() })).data
    toast.success(t('settings.email.sent', { email: to }))
  }),
)
const busy = computed(() => save.busy || sendTest.busy)

// Saved or removed: show what the server has now.
watch(() => props.settings, () => (form.value = fromServer()))
</script>

<template>
  <form id="mail-form" class="flex flex-col gap-6" @submit.prevent="save()">
    <FieldGroup v-if="!readOnly">
      <div class="grid gap-6 sm:grid-cols-[1fr_7rem]">
        <Field>
          <FieldLabel for="mail-host">{{ t('settings.email.server') }}</FieldLabel>
          <Input id="mail-host" v-model="form.host" required maxlength="253" placeholder="smtp.example.com" autocapitalize="none" autocomplete="off" spellcheck="false" :disabled="!canUpdate" />
        </Field>
        <Field>
          <FieldLabel for="mail-port">{{ t('settings.email.port') }}</FieldLabel>
          <Input id="mail-port" v-model.number="form.port" type="number" min="1" max="65535" required :disabled="!canUpdate" />
        </Field>
      </div>
      <Field>
        <div class="flex items-center gap-1.5">
          <FieldLabel id="mail-security">{{ t('settings.email.security') }}</FieldLabel>
          <InfoTip :text="t('settings.email.securityTip')" />
        </div>
        <RadioGroup :model-value="form.security" class="flex flex-wrap gap-x-6 gap-y-2" aria-labelledby="mail-security" :disabled="!canUpdate" @update:model-value="setSecurity">
          <div v-for="security in SECURITIES" :key="security" class="flex items-center gap-2">
            <RadioGroupItem :id="`mail-security-${security}`" :value="security" />
            <Label :for="`mail-security-${security}`" class="font-normal">{{ t(`settings.email.securities.${security}`) }}</Label>
          </div>
        </RadioGroup>
      </Field>
      <div class="grid gap-6 sm:grid-cols-2">
        <Field>
          <div class="flex items-center gap-1.5">
            <FieldLabel for="mail-username">{{ t('settings.email.username') }}</FieldLabel>
            <InfoTip :text="t('settings.email.usernameTip')" />
          </div>
          <Input id="mail-username" v-model="form.username" maxlength="320" autocapitalize="none" autocomplete="off" spellcheck="false" :disabled="!canUpdate" />
        </Field>
        <Field>
          <FieldLabel for="mail-password">{{ t('settings.email.password') }}</FieldLabel>
          <Input
            id="mail-password"
            v-model="form.password"
            type="password"
            maxlength="1024"
            autocomplete="new-password"
            :placeholder="passwordKept ? t('settings.email.passwordKept') : ''"
            :disabled="!canUpdate || !form.username.trim()"
          />
        </Field>
        <Field>
          <FieldLabel for="mail-from-name">{{ t('settings.email.fromName') }}</FieldLabel>
          <Input id="mail-from-name" v-model="form.from_name" maxlength="100" :disabled="!canUpdate" />
        </Field>
        <Field>
          <FieldLabel for="mail-from-address">{{ t('settings.email.fromAddress') }}</FieldLabel>
          <Input id="mail-from-address" v-model="form.from_address" type="email" required maxlength="254" placeholder="certifly@example.com" :disabled="!canUpdate" />
        </Field>
      </div>
    </FieldGroup>

    <Alert v-if="failure" variant="destructive" role="alert">
      <TriangleAlertIcon />
      <AlertTitle class="line-clamp-none">{{ failure.message }}</AlertTitle>
      <AlertDescription v-if="failure.answer"><span class="font-mono text-xs break-words">{{ failure.answer }}</span></AlertDescription>
    </Alert>

    <div v-if="auth.can('instance', 'update_settings')" class="flex flex-wrap items-center gap-2">
      <Button v-if="!readOnly" type="submit" :loading="save.busy" :disabled="busy || !dirty || !complete">{{ t('common.save') }}</Button>
      <Button type="button" variant="outline" :loading="sendTest.busy" :disabled="busy || (!readOnly && !complete)" @click="sendTest()">{{ t('settings.email.sendTest') }}</Button>
      <slot name="actions" :busy="busy" />
    </div>
  </form>
</template>
