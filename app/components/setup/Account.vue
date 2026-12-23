<script setup lang="ts">
import { FingerprintIcon } from '@lucide/vue'

import { RpcError } from '~/composables/useRpc'
import type { RpcOutput } from '~/types/api'

/**
 * Create the first admin: with the setup token when the instance cannot send mail, with a code by
 * email when it can, or through the identity provider. `created` tells whether a passkey should
 * follow or was turned down.
 */
const props = defineProps<{ config: RpcOutput<'auth_config.get'>['data']; pending: boolean }>()
const emit = defineEmits<{ created: [passkey: boolean] }>()

const { t, te } = useI18n()
const rpc = useRpc()
const route = useRoute()
const errorMessage = useErrorMessage()
const passkeys = usePasskeys()

const byToken = computed(() => props.config.setup_method === 'token')
const byEmail = computed(() => props.config.setup_method === 'email')
const oidc = computed(() => (props.config.oidc.enabled ? props.config.oidc : null))
const withPasskey = computed(() => byToken.value && passkeys.supported.value)

const query = (key: string) => (typeof route.query[key] === 'string' ? (route.query[key] as string) : '')
const token = ref(query('token'))
/** The setup link already brought the token, so there is nothing to type. */
const tokenFromLink = ref(!!token.value)
const failed = query('error')
const loginError = failed ? t(te(`auth.loginErrors.${failed}`) ? `auth.loginErrors.${failed}` : 'auth.loginErrors.unknown') : ''
// Keep the token out of the address bar and browser history once it is in the form.
onMounted(() => {
  if (Object.keys(route.query).length) void navigateTo({ query: {} }, { replace: true })
})

const name = ref('')
const email = ref('')
const codeSent = ref(false)
const busy = ref(false)
const formError = ref('')
const working = computed(() => busy.value || props.pending)

async function run(action: () => Promise<unknown>) {
  formError.value = ''
  busy.value = true
  try {
    await action()
    return true
  } catch (error) {
    formError.value = errorMessage(error)
    // A link with a wrong token: let the person type the right one.
    if (error instanceof RpcError && error.code === 'setup_token_invalid') tokenFromLink.value = false
    return false
  } finally {
    busy.value = false
  }
}

async function create(passkey: boolean) {
  const body = { setup_token: token.value.trim(), email: email.value.trim(), ...(name.value.trim() ? { name: name.value.trim() } : {}) }
  if (await run(() => rpc('setup_accounts.create', body))) emit('created', passkey)
}
async function sendCode() {
  const setup_token = token.value.trim()
  const sent = await run(() => rpc('sign_in_codes.create', { email: email.value.trim(), ...(setup_token ? { setup_token } : {}) }))
  if (sent) codeSent.value = true
  return sent
}

const form = useTemplateRef<HTMLFormElement>('form')
/** This button does not submit the form, so check the fields here. */
function createWithoutPasskey() {
  if (form.value?.reportValidity()) void create(false)
}
</script>

<template>
  <AuthCodeStep v-if="codeSent" :email="email" :resend="sendCode" @verified="emit('created', true)" @back="codeSent = false" />
  <Card v-else>
    <CardHeader>
      <CardTitle class="text-xl">{{ t('setup.account.title') }}</CardTitle>
      <CardDescription>{{ t('setup.account.description') }}</CardDescription>
    </CardHeader>
    <CardContent class="flex flex-col gap-6">
      <Alert v-if="loginError" variant="destructive">
        <AlertDescription>{{ loginError }}</AlertDescription>
      </Alert>
      <Alert v-if="config.setup_method === 'unavailable'">
        <AlertDescription>{{ t('auth.noSetupMethod') }}</AlertDescription>
      </Alert>

      <form v-if="byToken || byEmail" ref="form" class="flex flex-col gap-6" @submit.prevent="byToken ? create(withPasskey) : sendCode()">
        <FieldGroup>
          <Field v-if="config.setup_token_required && !tokenFromLink">
            <div class="flex items-center gap-1.5">
              <FieldLabel for="setup-token">{{ t('auth.setupToken') }}</FieldLabel>
              <InfoTip :text="t('auth.setupTokenHint')" />
            </div>
            <Input id="setup-token" v-model="token" type="password" autocomplete="off" required />
          </Field>
          <Field v-if="byToken">
            <FieldLabel for="name">{{ t('auth.name') }}</FieldLabel>
            <Input id="name" v-model="name" maxlength="100" autocomplete="name" :placeholder="t('auth.namePlaceholder')" />
          </Field>
          <Field>
            <div class="flex items-center gap-1.5">
              <FieldLabel for="email">{{ t('auth.email') }}</FieldLabel>
              <InfoTip v-if="byToken" :text="t('setup.account.emailTip')" />
            </div>
            <Input id="email" v-model="email" type="email" autocomplete="email" :placeholder="t('auth.emailPlaceholder')" required />
          </Field>
        </FieldGroup>
        <p v-if="withPasskey" class="text-sm text-muted-foreground">{{ t('setup.passkey.what') }}</p>
        <p v-if="formError" class="text-sm text-destructive" role="alert">{{ formError }}</p>
        <div class="flex flex-col gap-2">
          <Button type="submit" :loading="working">
            <FingerprintIcon v-if="withPasskey" />
            {{ withPasskey ? t('setup.account.createWithPasskey') : byToken ? t('auth.createAdminAccount') : t('auth.continueWithEmail') }}
          </Button>
          <Button v-if="withPasskey" type="button" variant="ghost" size="sm" :disabled="working" @click="createWithoutPasskey">{{ t('setup.passkey.skip') }}</Button>
        </div>
      </form>

      <AuthProviderButtons v-if="oidc" :name="oidc.display_name" :setup-token="token.trim() || undefined" />
    </CardContent>
  </Card>
</template>
