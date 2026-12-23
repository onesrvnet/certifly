import { copy, wipe } from './bytes'
import type { KeyvaultConfig } from './config'
import { bindingBytes, gcmDecrypt, gcmEncrypt, importDek, newWrappedDek, randomBytes, rewrapDek, unwrapDek, IV_BYTES, TAG_BYTES } from './envelope'
import { KeyvaultError } from './errors'

/** A key for stored data, wrapped with the master key. It is only ever unwrapped inside this package. */
export interface WrappedDataKey {
  kek_id: string
  wrapped_dek: Uint8Array
  dek_iv: Uint8Array
  dek_tag: Uint8Array
}

/** What a sealed chunk is longer than its plaintext. */
export const CHUNK_OVERHEAD = IV_BYTES + TAG_BYTES

/**
 * Encrypts data that is too large for a database row, such as session recordings, in chunks.
 * Each object has its own key, bound to the caller's binding string. Each chunk is bound to its
 * position, so chunks cannot be reordered or moved to another object. That none are missing at
 * the end is for the caller to check, who knows how many there are.
 */
export class DataVault {
  readonly #config: KeyvaultConfig

  constructor(config: KeyvaultConfig) {
    this.#config = config
  }

  async createKey(binding: string): Promise<WrappedDataKey> {
    return newWrappedDek(this.#config, bindingBytes(binding))
  }

  /** `iv || ciphertext || tag`. The IV is random, so sealing the same position again is safe. */
  async sealChunk(key: WrappedDataKey, binding: string, index: number, plaintext: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    const iv = randomBytes(IV_BYTES)
    const { ciphertext, tag } = await this.#withKey(key, binding, (dek) => gcmEncrypt(dek, iv, chunkBinding(binding, index), copy(plaintext)))
    const out = new Uint8Array(iv.byteLength + ciphertext.byteLength + tag.byteLength)
    out.set(iv)
    out.set(ciphertext, iv.byteLength)
    out.set(tag, iv.byteLength + ciphertext.byteLength)
    return out
  }

  async openChunk(key: WrappedDataKey, binding: string, index: number, sealed: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    if (sealed.byteLength < CHUNK_OVERHEAD) throw new KeyvaultError('invalid_record', 'The chunk is too short')
    const end = sealed.byteLength - TAG_BYTES
    return this.#withKey(key, binding, (dek) => gcmDecrypt(dek, sealed.slice(0, IV_BYTES), chunkBinding(binding, index), sealed.slice(IV_BYTES, end), sealed.slice(end)))
  }

  needsRewrap(key: WrappedDataKey): boolean {
    return key.kek_id !== this.#config.current_kek_id
  }

  rewrap(key: WrappedDataKey, binding: string): Promise<WrappedDataKey> {
    return rewrapDek(this.#config, key, bindingBytes(binding))
  }

  async #withKey<T>(key: WrappedDataKey, binding: string, use: (dek: CryptoKey) => Promise<T>): Promise<T> {
    const raw = await unwrapDek(this.#config, key, bindingBytes(binding))
    try {
      return await use(await importDek(raw))
    } finally {
      wipe(raw)
    }
  }
}

function chunkBinding(binding: string, index: number): Uint8Array<ArrayBuffer> {
  if (!Number.isSafeInteger(index) || index < 0) throw new KeyvaultError('invalid_binding', 'The chunk index must be a whole number')
  return bindingBytes(`${binding}#${index}`)
}
