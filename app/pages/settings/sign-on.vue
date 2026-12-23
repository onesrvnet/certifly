<script setup lang="ts">
import { ChevronRightIcon, InfoIcon, TriangleAlertIcon } from '@lucide/vue'
import { toast } from 'vue-sonner'

import type { SignOnInput, SignOnJoin, SignOnSettings } from '~/types/api'

/**
 * The identity provider people sign in with (admins). A new provider counts only once the admin
 * has signed in with it: saving leads there, and the server sends them back with the result.
 */
definePageMeta({ titleKey: 'settings.title', requires: ['instance', 'read_settings'] })

const { t } = useI18n()
const rpc = useRpc()
const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

useHead({ title: () => t('settings.signOn.title') })

const JOINS: SignOnJoin[] = ['invited', 'everyone']
const DEFAULT_SCOPES = 'openid profile email'

const { data: settings } = await useAsyncData('sign-on-settings', async () => (await rpc('sign_on_settings.get')).data, { default: () => null as SignOnSettings | null })
const readOnly = computed(() => settings.value?.source === 'env')
const canUpdate = computed(() => auth.can('instance', 'update_settings') && !readOnly.value)

/** After a test that failed, what was entered for it; otherwise what is stored. */
const known = computed(() => settings.value?.draft ?? settings.value?.config ?? null)
const fromServer = () => ({
  issuer: known.value?.issuer ?? '',
  client_id: known.value?.client_id ?? '',
  client_secret: '',
  display_name: known.value?.display_name ?? 'SSO',
  scopes: known.value?.scopes ?? DEFAULT_SCOPES,
  groups_claim: known.value?.groups_claim ?? '',
  trust_email: known.value?.trust_email ?? false,
  join: known.value?.join ?? ('invited' as SignOnJoin),
  domains: [...(known.value?.domains ?? [])],
})
const form = ref(fromServer())
watch(settings, () => (form.value = fromServer()))
const advanced = ref(form.value.scopes !== DEFAULT_SCOPES || !!form.value.groups_claim || form.value.trust_email)

const dirty = computed(() => !!settings.value?.draft || JSON.stringify(form.value) !== JSON.stringify(fromServer()))
const secretKept = computed(() => !!known.value && known.value.issuer === form.value.issuer.trim() && known.value.client_id === form.value.client_id.trim())
const complete = computed(() => /^https:\/\/\S+$/.test(form.value.issuer.trim()) && !!form.value.client_id.trim() && (secretKept.value || !!form.value.client_secret))
/** The name and who may join change without another sign-in. */
const needsTest = computed(() => {
  const now = settings.value?.config
  const { issuer, client_id, client_secret, scopes, groups_claim, trust_email } = form.value
  return !now || !!client_secret || now.issuer !== issuer.trim() || now.client_id !== client_id.trim() || now.scopes !== scopes.trim() || (now.groups_claim ?? '') !== groups_claim.trim() || now.trust_email !== trust_email
})

const checkDomain = (value: string) => (/^@?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(value) ? null : t('quickStart.badDomain', { value }))

const leaving = ref(false)
const save = useAction(async () => {
  const { client_secret, ...rest } = form.value
  const input: SignOnInput = { ...rest, issuer: rest.issuer.trim(), client_id: rest.client_id.trim(), groups_claim: rest.groups_claim.trim() || null, ...(client_secret ? { client_secret } : {}) }
  const res = await rpc('sign_on_settings.update', input)
  if (res.test_url) {
    leaving.value = true
    window.location.assign(res.test_url)
    return
  }
  settings.value = res.data
  toast.success(t('common.saved'))
})

// Back from the provider.
const TEST_ERRORS = ['oidc_state', 'oidc_email', 'sign_on_refused', 'sign_on_test_expired']
const testError = computed(() => {
  const code = route.query.test_error
  return typeof code === 'string' ? t(`settings.signOn.testErrors.${TEST_ERRORS.includes(code) ? code : 'other'}`) : null
})
onMounted(async () => {
  if (route.query.test !== 'done') return
  toast.success(t('settings.signOn.tested'))
  await router.replace({ query: {} })
})

const removing = ref(false)
const remove = useAction(async () => {
  try {
    settings.value = (await rpc('sign_on_settings.delete')).data
    toast.success(t('settings.signOn.remove.done'))
  } finally {
    removing.value = false
  }
})
</script>

<template>
  <SettingsSection v-if="settings" :title="t('settings.signOn.title')" :description="t('settings.signOn.description')">
    <div class="flex max-w-xl flex-col gap-6">
      <div>
        <Badge :variant="settings.config ? 'default' : 'outline'">{{ t(settings.config ? 'settings.signOn.on' : 'settings.signOn.off') }}</Badge>
      </div>

      <template v-if="readOnly">
        <Alert>
          <InfoIcon />
          <AlertDescription class="text-foreground">{{ t('settings.signOn.fromEnv') }}</AlertDescription>
        </Alert>
        <div v-if="settings.config" class="flex flex-wrap gap-2">
          <MetaChip :label="t('settings.signOn.issuer')"><span class="font-mono break-all">{{ settings.config.issuer }}</span></MetaChip>
          <MetaChip :label="t('settings.signOn.clientId')"><span class="font-mono break-all">{{ settings.config.client_id }}</span></MetaChip>
          <MetaChip :label="t('settings.signOn.name')">{{ settings.config.display_name }}</MetaChip>
        </div>
      </template>

      <Alert v-if="testError" variant="destructive" role="alert">
        <TriangleAlertIcon />
        <AlertTitle class="line-clamp-none">{{ t('settings.signOn.testFailed') }}</AlertTitle>
        <AlertDescription>{{ testError }}</AlertDescription>
      </Alert>

      <CaCopyField :label="t('settings.signOn.callback')" :value="settings.callback_url" />

      <form v-if="!readOnly" class="flex flex-col gap-6" @submit.prevent="save()">
        <FieldGroup>
          <Field>
            <div class="flex items-center gap-1.5">
              <FieldLabel for="so-issuer">{{ t('settings.signOn.issuer') }}</FieldLabel>
              <InfoTip :text="t('settings.signOn.issuerTip')" />
            </div>
            <Input id="so-issuer" v-model="form.issuer" type="url" required maxlength="500" placeholder="https://login.example.com" autocapitalize="none" autocomplete="off" spellcheck="false" :disabled="!canUpdate" />
          </Field>
          <Field>
            <FieldLabel for="so-client">{{ t('settings.signOn.clientId') }}</FieldLabel>
            <Input id="so-client" v-model="form.client_id" required maxlength="500" autocapitalize="none" autocomplete="off" spellcheck="false" :disabled="!canUpdate" />
          </Field>
          <Field>
            <FieldLabel for="so-secret">{{ t('settings.signOn.clientSecret') }}</FieldLabel>
            <Input id="so-secret" v-model="form.client_secret" type="password" maxlength="2000" autocomplete="new-password" :placeholder="secretKept ? t('settings.email.passwordKept') : ''" :disabled="!canUpdate" />
          </Field>
          <Field>
            <div class="flex items-center gap-1.5">
              <FieldLabel for="so-name">{{ t('settings.signOn.name') }}</FieldLabel>
              <InfoTip :text="t('settings.signOn.nameTip', { name: form.display_name.trim() || 'SSO' })" />
            </div>
            <Input id="so-name" v-model="form.display_name" maxlength="50" :disabled="!canUpdate" />
          </Field>

          <Field>
            <FieldLabel id="so-join">{{ t('settings.signOn.join') }}</FieldLabel>
            <RadioGroup v-model="form.join" class="flex flex-col gap-2" aria-labelledby="so-join" :disabled="!canUpdate">
              <div v-for="join in JOINS" :key="join" class="flex items-center gap-2">
                <RadioGroupItem :id="`so-join-${join}`" :value="join" />
                <Label :for="`so-join-${join}`" class="font-normal">{{ t(`settings.signOn.joins.${join}`) }}</Label>
              </div>
            </RadioGroup>
          </Field>
          <template v-if="form.join === 'everyone'">
            <ChipInput id="so-domains" v-model="form.domains" lowercase mono :label="t('settings.signOn.domains')" :info="t('settings.signOn.domainsTip')" placeholder="example.com" :check="checkDomain" :disabled="!canUpdate" />
            <Alert v-if="!form.domains.length" class="border-warning/40 bg-warning-soft text-warning">
              <TriangleAlertIcon />
              <AlertDescription class="text-foreground">{{ t('settings.signOn.openWarning') }}</AlertDescription>
            </Alert>
          </template>

          <div class="flex flex-col gap-6">
            <Button type="button" variant="ghost" size="sm" class="-ml-2 self-start" :aria-expanded="advanced" @click="advanced = !advanced">
              <ChevronRightIcon class="transition-transform motion-reduce:transition-none" :class="advanced && 'rotate-90'" />{{ t('settings.signOn.advanced') }}
            </Button>
            <template v-if="advanced">
              <Field>
                <FieldLabel for="so-scopes">{{ t('settings.signOn.scopes') }}</FieldLabel>
                <Input id="so-scopes" v-model="form.scopes" maxlength="500" class="font-mono" autocapitalize="none" autocomplete="off" spellcheck="false" :disabled="!canUpdate" />
              </Field>
              <Field>
                <div class="flex items-center gap-1.5">
                  <FieldLabel for="so-groups">{{ t('settings.signOn.groupsClaim') }}</FieldLabel>
                  <InfoTip :text="t('settings.signOn.groupsClaimTip')" />
                </div>
                <Input id="so-groups" v-model="form.groups_claim" maxlength="200" class="font-mono" placeholder="groups" autocapitalize="none" autocomplete="off" spellcheck="false" :disabled="!canUpdate" />
              </Field>
              <div class="flex flex-col gap-3">
                <div class="flex items-center gap-2">
                  <Switch id="so-trust" v-model="form.trust_email" :disabled="!canUpdate" />
                  <Label for="so-trust">{{ t('settings.signOn.trustEmail') }}</Label>
                  <InfoTip :text="t('settings.signOn.trustEmailTip')" />
                </div>
                <Alert v-if="form.trust_email" class="border-warning/40 bg-warning-soft text-warning">
                  <TriangleAlertIcon />
                  <AlertDescription class="text-foreground">{{ t('settings.signOn.trustEmailWarning') }}</AlertDescription>
                </Alert>
              </div>
            </template>
          </div>
        </FieldGroup>

        <div v-if="canUpdate" class="flex flex-wrap items-center gap-2">
          <Button type="submit" :loading="save.busy || leaving" :disabled="save.busy || leaving || !dirty || !complete">{{ needsTest ? t('settings.signOn.testAndSave') : t('common.save') }}</Button>
          <Button v-if="settings.source === 'stored'" type="button" variant="ghost" class="text-destructive sm:ml-auto" :disabled="save.busy" @click="removing = true">{{ t('settings.signOn.remove.button') }}</Button>
        </div>
      </form>
    </div>

    <Dialog v-model:open="removing">
      <DialogContent class="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{{ t('settings.signOn.remove.title') }}</DialogTitle>
          <DialogDescription>{{ t('settings.signOn.remove.text') }}</DialogDescription>
        </DialogHeader>
        <Alert v-if="settings.dependent_users" variant="destructive">
          <TriangleAlertIcon />
          <AlertDescription>{{ t('settings.signOn.remove.people', settings.dependent_users) }}</AlertDescription>
        </Alert>
        <DialogFooter>
          <Button variant="outline" @click="removing = false">{{ t('common.cancel') }}</Button>
          <Button variant="destructive" :loading="remove.busy" @click="remove()">{{ t('settings.signOn.remove.button') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </SettingsSection>
</template>
