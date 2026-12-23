import type { CaKeyProvider, DataVaultHandle } from '@certifly/core/context'
import { DataVault, type EncryptedKeyRecord, hashFor, type HashAlgorithm, type KeyAlgorithm, type KeyvaultConfig, LocalKeyProvider, loadKeyvaultConfig, type Signer, type SignerOptions, type WrappedDataKey } from '@certifly/keyvault'

let config: Promise<KeyvaultConfig> | undefined
let provider: Promise<LocalKeyProvider> | undefined
let vault: Promise<DataVault> | undefined

/** The master key(s) from the environment, imported into WebCrypto once. */
function keyvaultConfig(): Promise<KeyvaultConfig> {
  config ??= (async () => {
    const values = env()
    return loadKeyvaultConfig({ master_key: values.CERTIFLY_MASTER_KEY!, previous_master_keys: values.CERTIFLY_MASTER_KEY_PREVIOUS, session_secret: values.SECRET_KEY })
  })()
  return config
}

/**
 * The CA key store, built from the master key(s) in the environment. Importing the keys into
 * WebCrypto is asynchronous, so this starts at boot (server/plugins/00.migrate.ts) and every
 * key operation waits for it.
 */
export function keyProviderReady(): Promise<LocalKeyProvider> {
  provider ??= keyvaultConfig().then((values) => new LocalKeyProvider(values))
  return provider
}

const dataVaultReady = () => (vault ??= keyvaultConfig().then((values) => new DataVault(values)))

/** Like `deferredKeyProvider`, for the keys of recordings. */
export function deferredDataVault(): DataVaultHandle {
  return {
    createKey: async (binding: string) => (await dataVaultReady()).createKey(binding),
    sealChunk: async (key: WrappedDataKey, binding: string, index: number, plaintext: Uint8Array) => (await dataVaultReady()).sealChunk(key, binding, index, plaintext),
    openChunk: async (key: WrappedDataKey, binding: string, index: number, sealed: Uint8Array) => (await dataVaultReady()).openChunk(key, binding, index, sealed),
    needsRewrap: async (key: WrappedDataKey) => (await dataVaultReady()).needsRewrap(key),
    rewrap: async (key: WrappedDataKey, binding: string) => (await dataVaultReady()).rewrap(key, binding),
  }
}

/** A synchronous handle on the key store for the domain context; each call waits until it is loaded. */
export function deferredKeyProvider(): CaKeyProvider {
  return {
    generate: async (algorithm: KeyAlgorithm, binding: string) => (await keyProviderReady()).generate(algorithm, binding),
    sign: async (record: EncryptedKeyRecord, binding: string, data: Uint8Array, hash: HashAlgorithm) => (await keyProviderReady()).sign(record, binding, data, hash),
    publicKey: async (record: EncryptedKeyRecord, binding: string) => (await keyProviderReady()).publicKey(record, binding),
    signer(record: EncryptedKeyRecord, binding: string, algorithm: KeyAlgorithm, options?: SignerOptions): Signer {
      return Object.freeze({
        key_algorithm: algorithm,
        hash: options?.hash ?? hashFor(algorithm),
        sign: async (data: Uint8Array) => (await keyProviderReady()).signer(record, binding, algorithm, options).sign(data),
      })
    },
    importPkcs8: async (pkcs8: Uint8Array, binding: string) => (await keyProviderReady()).importPkcs8(pkcs8, binding),
    needsRewrap: async (record: EncryptedKeyRecord) => (await keyProviderReady()).needsRewrap(record),
    rewrap: async (record: EncryptedKeyRecord, binding: string) => (await keyProviderReady()).rewrap(record, binding),
  }
}
