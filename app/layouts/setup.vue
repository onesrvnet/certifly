<script setup lang="ts">
/** Setting up certifly: the logo on top and one centred card. */
</script>

<template>
  <div class="flex min-h-svh flex-col items-center gap-8 bg-sidebar px-4 py-10 sm:justify-center">
    <div class="flex h-8 items-center"><AppLogo /></div>
    <main class="flex w-full max-w-lg flex-col gap-6">
      <slot />
    </main>
    <ReauthDialog />
  </div>
</template>
