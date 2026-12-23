<script setup lang="ts">
import { KeyRoundIcon } from '@lucide/vue'

/**
 * "Continue with <provider>" button for the configured OpenID Connect provider. It is a full
 * page load to the start URL; the flow comes back to /login?error=… if it fails. A setup token
 * is passed along for the first sign-in on an empty instance, `redirect` is the page to go on to. `separator` adds an "or" line below.
 */
const props = defineProps<{ name: string; setupToken?: string; redirect?: string; separator?: boolean }>()

const { t } = useI18n()

const href = computed(() => {
  const query = new URLSearchParams()
  if (props.setupToken) query.set('setup_token', props.setupToken)
  if (props.redirect && props.redirect !== '/') query.set('redirect', props.redirect)
  return query.size ? `/auth/oidc?${query}` : '/auth/oidc'
})
</script>

<template>
  <div class="flex flex-col gap-2">
    <Button variant="outline" as-child>
      <a :href="href"><KeyRoundIcon />{{ t('auth.continueWith', { provider: name }) }}</a>
    </Button>
  </div>
  <div v-if="separator" class="flex items-center gap-3 text-xs uppercase text-muted-foreground">
    <Separator class="flex-1" />{{ t('auth.or') }}<Separator class="flex-1" />
  </div>
</template>
