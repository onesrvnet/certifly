import { formatAuthorizedKey, parseAuthorizedKey, PkiError, type SshPublicKey } from '@certifly/pki'
import { ValidationError } from './errors'

export const MIN_RSA_BITS = 2048

/** Parse a user- or host-supplied public key line; any refusal is `ssh_key_type`. */
export async function parseSubmittedKey(line: string, options: { allowSk?: boolean } = {}): Promise<SshPublicKey> {
  try {
    const key = await parseAuthorizedKey(String(line ?? ''), { min_rsa_bits: MIN_RSA_BITS })
    if (key.sk && !options.allowSk) throw new PkiError('invalid_ssh_key', 'Security keys cannot be host keys')
    return key
  } catch (error) {
    if (error instanceof PkiError) throw new ValidationError(error.message, 'ssh_key_type')
    throw error
  }
}

/** A key as stored and compared: `<type> <base64>` without its comment. */
export const plainKeyLine = (key: SshPublicKey) => formatAuthorizedKey(key, '')
