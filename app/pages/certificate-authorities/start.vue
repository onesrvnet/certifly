<script setup lang="ts">
import { CircleCheckIcon, DownloadIcon, LandmarkIcon, MonitorDownIcon, NetworkIcon } from '@lucide/vue'

import type { CertificateAuthorityDetail, QuickStartTemplate, RpcOutput } from '~/types/api'

/** The first CA in one step: a root, an issuing CA below it and templates for the given domains. */
definePageMeta({ titleKey: 'quickStart.title', requires: ['instance', 'create_certificate_authority'] })

const { t } = useI18n()
const rpc = useRpc()

useHead({ title: () => t('quickStart.title') })

const TEMPLATES: QuickStartTemplate[] = ['webserver_tls', 'webserver_acme', 'mtls_server', 'mtls_client', 'device_est']

const organization = ref('')
const domains = ref<string[]>([])
const templates = ref<QuickStartTemplate[]>(['webserver_tls', 'webserver_acme'])
const created = ref<RpcOutput<'ca_quick_starts.create'>['data'] | null>(null)

const checkDomain = (value: string) => (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(value) ? null : t('quickStart.badDomain', { value }))
const shownName = computed(() => organization.value.trim() || t('quickStart.organizationPlaceholder'))

function toggle(id: QuickStartTemplate, on: boolean) {
  templates.value = TEMPLATES.filter((other) => (other === id ? on : templates.value.includes(other)))
}

const submit = useAction(async () => {
  created.value = (await rpc('ca_quick_starts.create', { organization: organization.value.trim(), domains: domains.value, templates: templates.value })).data
})

const root = ref<CertificateAuthorityDetail | null>(null)
const installOpen = ref(false)
const install = useAction(async () => {
  if (!created.value) return
  root.value ??= (await rpc('certificate_authorities.get', { id: created.value.root.id })).data
  installOpen.value = true
})
</script>

<template>
  <div class="mx-auto flex w-full max-w-xl flex-col gap-6 p-4 md:p-10">
    <Card v-if="created">
      <CardContent class="flex flex-col items-center gap-4 py-6 text-center">
        <span class="flex size-12 items-center justify-center rounded-full bg-brand-soft text-primary"><CircleCheckIcon class="size-6" /></span>
        <div class="flex flex-col gap-1">
          <h2 class="text-lg font-semibold tracking-tight">{{ t('quickStart.done.title') }}</h2>
          <p class="text-sm text-muted-foreground">{{ t('quickStart.done.text') }}</p>
        </div>
        <div class="flex w-full flex-col gap-2">
          <Button as-child><a :href="`/api/pki/ca/${created.root.slug}.crt`" download><DownloadIcon />{{ t('quickStart.done.download') }}</a></Button>
          <Button variant="outline" :loading="install.busy" @click="install()"><MonitorDownIcon />{{ t('cas.install.button') }}</Button>
          <Button variant="outline" as-child><NuxtLink to="/certificates/issue">{{ t('quickStart.done.issue') }}</NuxtLink></Button>
          <Button variant="ghost" as-child><NuxtLink to="/">{{ t('setup.done.dashboard') }}</NuxtLink></Button>
        </div>
      </CardContent>
      <CaInstallRootDialog v-if="root" v-model:open="installOpen" :root="rootCertificateOf(root)" />
    </Card>

    <Card v-else>
      <CardHeader><CardTitle>{{ t('quickStart.title') }}</CardTitle></CardHeader>
      <CardContent>
        <form class="flex flex-col gap-6" @submit.prevent="submit()">
          <Field>
            <FieldLabel for="qs-organization">{{ t('quickStart.organization') }}</FieldLabel>
            <Input id="qs-organization" v-model="organization" maxlength="50" required autocomplete="organization" :placeholder="t('quickStart.organizationPlaceholder')" />
          </Field>
          <ChipInput id="qs-domains" v-model="domains" lowercase mono :label="t('quickStart.domains')" :info="t('quickStart.domainsTip')" :placeholder="t('quickStart.domainsPlaceholder')" :check="checkDomain" />

          <FieldSet class="gap-3">
            <div class="flex items-center gap-1.5">
              <FieldLegend variant="label" class="mb-0">{{ t('quickStart.templates') }}</FieldLegend>
              <InfoTip :text="t('quickStart.templatesTip')" />
            </div>
            <div v-for="id in TEMPLATES" :key="id" class="flex items-start gap-3">
              <Checkbox :id="`qs-${id}`" class="mt-0.5" :model-value="templates.includes(id)" @update:model-value="(on) => toggle(id, on === true)" />
              <Label :for="`qs-${id}`" class="flex flex-1 flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 leading-snug">
                <span>{{ t(`quickStart.presets.${id}.title`) }}</span>
                <span class="font-normal text-muted-foreground">{{ t(`quickStart.presets.${id}.text`) }}</span>
              </Label>
            </div>
          </FieldSet>

          <div class="flex flex-col gap-2 rounded-md border bg-muted/30 p-3 text-sm">
            <span class="text-xs font-medium text-muted-foreground">{{ t('quickStart.creates') }}</span>
            <div class="flex items-center gap-2">
              <LandmarkIcon class="size-4 shrink-0 text-primary" />
              <span class="min-w-0 flex-1 break-words">{{ t('quickStart.root', { name: shownName }) }}</span>
              <span class="shrink-0 text-muted-foreground">{{ t('quickStart.years', { count: 10 }) }}</span>
            </div>
            <div class="flex items-center gap-2 pl-6">
              <NetworkIcon class="size-4 shrink-0 text-primary" />
              <span class="min-w-0 flex-1 break-words">{{ t('quickStart.issuing', { name: shownName }) }}</span>
              <span class="shrink-0 text-muted-foreground">{{ t('quickStart.years', { count: 5 }) }}</span>
            </div>
          </div>

          <div class="flex flex-wrap items-center justify-between gap-2">
            <Button type="button" variant="link" class="px-0" as-child><NuxtLink to="/certificate-authorities/new?kind=external">{{ t('quickStart.ownRoot') }}</NuxtLink></Button>
            <Button type="submit" :loading="submit.busy" :disabled="!organization.trim() || !domains.length">{{ t('quickStart.submit') }}</Button>
          </div>
        </form>
      </CardContent>
    </Card>
  </div>
</template>
