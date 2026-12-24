interface RevocableKey {
  id: string
  permissions: { revoke: boolean }
}

/**
 * Opens the revoke dialog for the key in `?revoke=<id>`, the link the CLI opens to remove a key.
 * The person still confirms it there. `finish` closes the tab once that key is revoked.
 */
export function useRevokeLink<T extends RevocableKey>(keys: Readonly<Ref<T[]>>, open: (key: T) => void) {
  const route = useRoute()
  const router = useRouter()
  let linked: string | null = null
  onMounted(() => {
    watch(
      keys,
      (list) => {
        const key = list.find((k) => k.id === route.query.revoke)
        if (!key) return
        if (key.permissions.revoke) {
          linked = key.id
          open(key)
        }
        void router.replace({ query: { ...route.query, revoke: undefined } })
      },
      { immediate: true },
    )
  })
  return {
    finish: (id: string) => {
      if (id === linked) closeTabSoon()
    },
  }
}
