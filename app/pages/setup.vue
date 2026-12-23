<script setup lang="ts">
import { CircleCheckIcon, FingerprintIcon, InfoIcon, TriangleAlertIcon } from '@lucide/vue'

import type { MailSettings, SetupStep } from '~/types/api'

/**
 * The first setup: account and passkey, master key, email. The server remembers the step, and the
 * first admin is sent here until they are through (`middleware/auth.global.ts`).
 */
definePageMeta({ layout: 'setup' })

const { t } = useI18n()
const rpc = useRpc()
const auth = useAuthStore()
const errorMessage = useErrorMessage()
const passkeys = usePasskeys()

useHead({ title: () => t('auth.setupTitle') })

const { data: config } = await useAsyncData('auth-config', async () => (await rpc('auth_config.get')).data)
// Set up already, and not signed in.
if (!auth.user && !config.value?.setup_method) await navigateTo('/login', { replace: true })

const finished = ref(false)
const step = computed(() => (finished.value ? 'done' : auth.user ? auth.setup?.step : 'account'))
const steps = computed(() => [t('setup.steps.account'), t('setup.steps.masterKey'), t('setup.steps.email')])
const current = computed(() => ({ account: 0, passkey: 0, master_key: 1, email: 2, done: 3 })[step.value ?? 'done'])

/** Tell the server a step is done or skipped, and show the next one. */
async function complete(completed: SetupStep, skip = false) {
  const { setup } = (await rpc('setup_steps.update', { step: completed, ...(skip ? { skip } : {}) })).data
  if (!setup) finished.value = true
  auth.setup = setup
}

const formError = ref('')
const run = useAction(async (action: () => Promise<void>) => {
  formError.value = ''
  await action()
})

async function addPasskey() {
  try {
    await passkeys.register(passkeys.defaultName())
    return true
  } catch (error) {
    // Too long ago to add one, and there may be no other way to confirm it is them: start again.
    if (isReauthRequired(error)) formError.value = t('setup.passkey.stale')
    else if (!isPasskeyCancel(error)) formError.value = errorMessage(error)
    return false
  }
}
const createPasskey = () =>
  run(async () => {
    if (await addPasskey()) await complete('passkey')
  })

const created = (withPasskey: boolean) =>
  run(async () => {
    await auth.load()
    if (auth.setup?.step !== 'passkey') return
    if (!withPasskey) return complete('passkey', true)
    // After a code by email, the passkey is offered on its own card.
    if (config.value?.setup_method === 'token' && (await addPasskey())) await complete('passkey')
  })

/** The person ticked that they keep a copy of the master key. */
const saved = ref(false)

const mail = ref<MailSettings | null>(null)
async function loadEmailStep() {
  if (step.value !== 'email' || mail.value) return
  mail.value = (await rpc('mail_settings.get')).data
}
onMounted(() => void loadEmailStep())
watch(step, () => void loadEmailStep())
const addPasskeyInstead = () =>
  run(async () => {
    if (await addPasskey()) await auth.load()
  })

async function signOut() {
  await auth.logout()
  await navigateTo('/login', { replace: true })
}
</script>

<template>
  <div class="contents">
    <SetupSteps :steps="steps" :current="current" />

    <SetupAccount v-if="step === 'account' && config" :config="config" :pending="run.busy" @created="created" />

    <Card v-else-if="step === 'passkey'">
      <CardHeader>
        <CardTitle class="text-xl">{{ t('setup.passkey.title') }}</CardTitle>
        <CardDescription>{{ t('setup.passkey.what') }}</CardDescription>
      </CardHeader>
      <CardContent class="flex flex-col gap-4">
        <p v-if="!passkeys.supported.value" class="text-sm text-destructive" role="alert">{{ t('passkeys.unsupported') }}</p>
        <p v-if="formError" class="text-sm text-destructive" role="alert">{{ formError }}</p>
        <div class="flex flex-col gap-2">
          <Button :loading="run.busy" :disabled="!passkeys.supported.value" @click="createPasskey()"><FingerprintIcon />{{ t('passkeys.add') }}</Button>
          <Button variant="ghost" size="sm" :disabled="run.busy" @click="run(() => complete('passkey', true))">{{ t('setup.passkey.skip') }}</Button>
        </div>
      </CardContent>
    </Card>

    <Card v-else-if="step === 'master_key'">
      <CardHeader>
        <CardTitle class="text-xl">{{ t('setup.masterKey.title') }}</CardTitle>
        <CardDescription>{{ t('setup.masterKey.description') }}</CardDescription>
      </CardHeader>
      <CardContent class="flex flex-col gap-6">
        <Alert>
          <TriangleAlertIcon />
          <AlertTitle class="line-clamp-none">{{ t('setup.masterKey.warningTitle') }}</AlertTitle>
          <AlertDescription>{{ t('setup.masterKey.warning') }}</AlertDescription>
        </Alert>
        <div class="flex flex-col gap-1.5 text-sm">
          <span>{{ t('setup.masterKey.where') }}</span>
          <code class="self-start rounded bg-muted px-2 py-1 font-mono text-xs">CERTIFLY_MASTER_KEY</code>
        </div>
        <div class="flex items-center gap-2">
          <Checkbox id="key-saved" v-model="saved" />
          <Label for="key-saved">{{ t('setup.masterKey.saved') }}</Label>
        </div>
        <Button :loading="run.busy" :disabled="!saved" @click="run(() => complete('master_key'))">{{ t('common.continue') }}</Button>
      </CardContent>
    </Card>

    <Card v-else-if="step === 'email'">
      <CardHeader>
        <CardTitle class="text-xl">{{ t('settings.email.title') }}</CardTitle>
        <CardDescription>{{ t('settings.email.description') }}</CardDescription>
      </CardHeader>
      <CardContent class="flex flex-col gap-6">
        <template v-if="mail">
          <Alert v-if="!auth.setup?.can_skip">
            <InfoIcon />
            <AlertTitle class="line-clamp-none">{{ t('setup.email.neededTitle') }}</AlertTitle>
            <AlertDescription class="flex flex-col items-start gap-3">
              <span>{{ t('setup.email.needed') }}</span>
              <Button v-if="passkeys.supported.value" variant="outline" size="sm" class="text-foreground" :loading="run.busy" @click="addPasskeyInstead()"><FingerprintIcon />{{ t('passkeys.add') }}</Button>
            </AlertDescription>
          </Alert>
          <p v-if="formError" class="text-sm text-destructive" role="alert">{{ formError }}</p>
          <SettingsMailForm :settings="mail" @saved="run(() => complete('email'))">
            <template #actions="{ busy }">
              <Button v-if="auth.setup?.can_skip" type="button" variant="ghost" class="ml-auto" :disabled="busy || run.busy" @click="run(() => complete('email', true))">{{ t('setup.email.skip') }}</Button>
            </template>
          </SettingsMailForm>
        </template>
        <Skeleton v-else class="h-80 w-full" />
      </CardContent>
    </Card>

    <Card v-else-if="step === 'done'">
      <CardContent class="flex flex-col items-center gap-6 py-6 text-center">
        <span class="flex size-14 items-center justify-center rounded-full bg-brand-soft text-primary"><CircleCheckIcon class="size-7" /></span>
        <div class="flex flex-col gap-1">
          <h1 class="text-xl font-semibold">{{ t('setup.done.title') }}</h1>
          <p class="text-muted-foreground">{{ t('setup.done.text') }}</p>
        </div>
        <div class="flex w-full flex-col gap-2">
          <Button as-child><NuxtLink to="/certificate-authorities/start">{{ t('setup.done.firstCa') }}</NuxtLink></Button>
          <Button variant="ghost" size="sm" as-child><NuxtLink to="/">{{ t('setup.done.dashboard') }}</NuxtLink></Button>
        </div>
      </CardContent>
    </Card>

    <p v-if="auth.user && step !== 'done'" class="text-center text-sm text-muted-foreground">
      {{ t('setup.signedInAs', { email: auth.user.email }) }}
      <Button variant="link" size="sm" class="h-auto px-1" @click="signOut">{{ t('userMenu.logout') }}</Button>
    </p>
  </div>
</template>
