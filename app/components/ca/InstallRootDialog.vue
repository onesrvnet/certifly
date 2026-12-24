<script setup lang="ts">
import { TriangleAlertIcon } from '@lucide/vue'

import type { CertificateAuthorityDetail } from '~/types/api'

/** The command that makes a device trust a CA's root, for each system. */
const open = defineModel<boolean>('open', { default: false })
const props = defineProps<{ ca: Pick<CertificateAuthorityDetail, 'active_certificate' | 'chain'> }>()
const { t } = useI18n()

const root = computed(() => rootCertificateOf(props.ca))
const system = ref<InstallSystem>('debian')
</script>

<template>
  <Dialog v-model:open="open">
    <DialogScrollContent v-if="root" class="sm:max-w-xl">
      <DialogHeader>
        <DialogTitle>{{ t('cas.install.title', { name: commonNameOf(root.subject) }) }}</DialogTitle>
        <DialogDescription class="sr-only">{{ t('cas.install.button') }}</DialogDescription>
      </DialogHeader>
      <div class="flex min-w-0 flex-col gap-4">
        <Tabs v-model="system">
          <TabsList class="grid h-auto w-full grid-cols-2 sm:grid-cols-4">
            <TabsTrigger v-for="id in INSTALL_SYSTEMS" :key="id" :value="id" class="h-7">{{ t(`cas.install.systems.${id}`) }}</TabsTrigger>
          </TabsList>
          <TabsContent v-for="id in INSTALL_SYSTEMS" :key="id" :value="id" class="mt-2">
            <CaCopyField :label="t(id === 'windows' ? 'cas.install.runWindows' : 'cas.install.run')" :value="installRootCommand(id, root)" />
          </TabsContent>
        </Tabs>
        <div class="flex flex-col gap-1">
          <span class="text-xs text-muted-foreground">{{ t('cas.detail.fingerprint') }}</span>
          <span class="font-mono text-xs break-all">{{ colonHex(root.fingerprint_sha256) }}</span>
        </div>
        <Alert class="border-warning/40 bg-warning-soft text-warning">
          <TriangleAlertIcon />
          <AlertDescription class="text-foreground">
            <p>{{ t('cas.install.warning') }}</p>
            <p>{{ t('cas.install.ownLists') }}</p>
          </AlertDescription>
        </Alert>
      </div>
      <DialogFooter>
        <Button @click="open = false">{{ t('common.done') }}</Button>
      </DialogFooter>
    </DialogScrollContent>
  </Dialog>
</template>
