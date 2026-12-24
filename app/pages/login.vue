<script setup lang="ts">
import { FingerprintIcon } from '@lucide/vue'

definePageMeta({ layout: 'auth' })

const { t, te } = useI18n()
const rpc = useRpc()
const auth = useAuthStore()
const route = useRoute()
const errorMessage = useErrorMessage()

const { data: config } = await useAsyncData('auth-config', async () => (await rpc('auth_config.get')).data)

// Nobody has an account yet, or the first admin has not finished creating theirs.
if (config.value?.setup_method) {
  const { setup_token: token, error } = route.query
  await navigateTo({ path: '/setup', query: { ...(token ? { token } : {}), ...(error ? { error } : {}) } }, { replace: true })
}

const oidc = computed(() => (config.value?.oidc.enabled ? config.value.oidc : null))
/** False when the instance cannot send mail: then only passkeys and the identity provider sign in. */
const emailEnabled = computed(() => config.value?.email_enabled ?? true)

useHead({ title: () => t('auth.signInTitle') })

const description = computed(() => (emailEnabled.value ? t('auth.signInDescription') : t('auth.signInDescriptionNoEmail')))

const step = ref<'email' | 'code'>('email')
const email = ref('')
const pending = ref(false)
const formError = ref('')

const loginError = computed(() => {
  const value = route.query.error
  if (typeof value !== 'string' || !value) return ''
  return te(`auth.loginErrors.${value}`) ? t(`auth.loginErrors.${value}`) : t('auth.loginErrors.unknown')
})

async function requestCode() {
  formError.value = ''
  pending.value = true
  try {
    await rpc('sign_in_codes.create', { email: email.value.trim() })
    step.value = 'code'
    return true
  } catch (error) {
    formError.value = errorMessage(error)
    return false
  } finally {
    pending.value = false
  }
}

async function onVerified() {
  await auth.load()
  await navigateTo(safeRedirect(route.query.redirect), { replace: true })
}

function changeEmail() {
  step.value = 'email'
  formError.value = ''
}

const passkeys = usePasskeys()
const passkeyPending = ref(false)

async function signInWithPasskey(autofill = false) {
  if (!autofill) passkeyPending.value = true
  formError.value = ''
  try {
    await passkeys.signIn(autofill)
    await onVerified()
  } catch (error) {
    // Dismissing the prompt, or the autofill request being replaced by the button, isn't an
    // error. Autofill is only an offer: when the browser cannot make it, say nothing.
    if (!autofill && !isPasskeyCancel(error)) formError.value = errorMessage(error)
  } finally {
    if (!autofill) passkeyPending.value = false
  }
}

// Offer saved passkeys in the email field's suggestions where the browser can.
onMounted(async () => {
  if (!(await passkeys.supportsAutofill())) return
  void signInWithPasskey(true)
})
onBeforeUnmount(() => passkeys.cancel())
</script>

<template>
  <AuthCodeStep v-if="step === 'code'" :email="email" :resend="requestCode" @verified="onVerified" @back="changeEmail" />
  <Card v-else>
    <CardHeader class="text-center">
      <CardTitle class="text-xl">{{ t('auth.signInTitle') }}</CardTitle>
      <CardDescription>{{ description }}</CardDescription>
    </CardHeader>
    <CardContent class="flex flex-col gap-6">
      <Alert v-if="loginError" variant="destructive">
        <AlertDescription>{{ loginError }}</AlertDescription>
      </Alert>

      <AuthProviderButtons v-if="oidc" :name="oidc.display_name" :redirect="safeRedirect(route.query.redirect)" :separator="emailEnabled" />

      <form v-if="emailEnabled" class="flex flex-col gap-4" @submit.prevent="requestCode">
        <FieldGroup>
          <Field>
            <FieldLabel for="email">{{ t('auth.email') }}</FieldLabel>
            <!-- "webauthn" lets the browser suggest saved passkeys here. -->
            <Input id="email" v-model="email" type="email" autocomplete="email webauthn" :placeholder="t('auth.emailPlaceholder')" required />
          </Field>
        </FieldGroup>
        <p v-if="formError" class="text-sm text-destructive" role="alert">{{ formError }}</p>
        <Button type="submit" :loading="pending">{{ t('auth.continueWithEmail') }}</Button>
      </form>

      <Button v-if="passkeys.supported.value" variant="outline" :disabled="passkeyPending" @click="signInWithPasskey()">
        <FingerprintIcon />{{ t('passkeys.signIn') }}
      </Button>
      <p v-if="formError && !emailEnabled" class="text-sm text-destructive" role="alert">{{ formError }}</p>
    </CardContent>
  </Card>
</template>
