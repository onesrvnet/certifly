import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { buildSshCertificate, formatAuthorizedKey, generateSshSerial, parseAuthorizedKey, parseOpenSshPrivateKey, parsePrivateKeyForImport, PkiError, SshWriter, sshPublicKeyFromSpki, verifySshsig } from '../src'
import { keyvault, OPENSSL_VERSION, tempDir } from './helpers'
import { HAS_SSH_KEYGEN, run, runOk, SKIP_SSH_REASON, testCa, type CaKind } from './ssh-helpers'

const dirs: Array<{ cleanup: () => void }> = []
function scratch() {
  const dir = tempDir()
  dirs.push(dir)
  return dir
}
afterAll(() => dirs.forEach((d) => d.cleanup()))

const KEY_KINDS: Array<{ name: string; args: string[]; type: string }> = [
  { name: 'ed25519', args: ['-t', 'ed25519'], type: 'ssh-ed25519' },
  { name: 'ecdsa-256', args: ['-t', 'ecdsa', '-b', '256'], type: 'ecdsa-sha2-nistp256' },
  { name: 'ecdsa-384', args: ['-t', 'ecdsa', '-b', '384'], type: 'ecdsa-sha2-nistp384' },
  { name: 'rsa-2048', args: ['-t', 'rsa', '-b', '2048'], type: 'ssh-rsa' },
]

function keygen(dir: string, name: string, args: string[]): { pub: string; path: string } {
  runOk('ssh-keygen', [...args, '-q', '-N', '', '-C', `${name}@test`, '-f', join(dir, name)])
  return { pub: readFileSync(join(dir, `${name}.pub`), 'utf8').trim(), path: join(dir, name) }
}

describe.skipIf(!HAS_SSH_KEYGEN)('SSHSIG, made by ssh-keygen -Y sign', () => {
  const NAMESPACE = 'certifly-host@certifly'
  it.each(KEY_KINDS)('verifies a $name signature and its key', async ({ name, args }) => {
    const t = scratch()
    const { pub, path } = keygen(t.dir, name, args)
    const message = new TextEncoder().encode(`nonce-${crypto.randomUUID()}`)
    const file = t.write('message', message)
    runOk('ssh-keygen', ['-Y', 'sign', '-n', NAMESPACE, '-f', path, file])
    const armored = readFileSync(`${file}.sig`, 'utf8')
    const result = await verifySshsig(armored, message, NAMESPACE)
    expect(result.public_key.fingerprint).toBe((await parseAuthorizedKey(pub)).fingerprint)
    await expect(verifySshsig(armored, message, 'other@certifly')).rejects.toMatchObject({ code: 'invalid_ssh_signature' })
    await expect(verifySshsig(armored, new TextEncoder().encode('different'), NAMESPACE)).rejects.toMatchObject({ code: 'invalid_ssh_signature' })
  })

  it('rejects garbage', async () => {
    await expect(verifySshsig('nope', new Uint8Array(1), NAMESPACE)).rejects.toMatchObject({ code: 'invalid_ssh_signature' })
    await expect(verifySshsig('-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----', new Uint8Array(1), NAMESPACE)).rejects.toBeInstanceOf(PkiError)
  })
})

describe.skipIf(!HAS_SSH_KEYGEN)('private key import', () => {
  it.each(KEY_KINDS)('imports an unencrypted openssh-key-v1 $name key into the keyvault', async ({ name, args }) => {
    const t = scratch()
    const { pub, path } = keygen(t.dir, name, args)
    const kv = await keyvault()
    const parsed = parsePrivateKeyForImport(readFileSync(path, 'utf8'))
    const imported = await kv.importPkcs8(parsed.pkcs8, `ca_key:test:import-${name}`)
    const key = await sshPublicKeyFromSpki(imported.public_key_spki)
    expect(key.fingerprint).toBe((await parseAuthorizedKey(pub)).fingerprint)
  })

  it.skipIf(!OPENSSL_VERSION)('imports PKCS#8 PEM keys made by openssl', async () => {
    const t = scratch()
    const kv = await keyvault()
    for (const args of [['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384'], ['-algorithm', 'ed25519']]) {
      const pem = runOk('openssl', ['genpkey', ...args])
      const imported = await kv.importPkcs8(parsePrivateKeyForImport(pem).pkcs8, 'ca_key:test:p8')
      const key = await sshPublicKeyFromSpki(imported.public_key_spki)
      const pubPem = run('openssl', ['pkey', '-pubout'], { input: pem }).stdout
      expect(pubPem).toContain('BEGIN PUBLIC KEY')
      expect(key.type).toBe(args[1] === 'ed25519' ? 'ssh-ed25519' : 'ecdsa-sha2-nistp384')
    }
    void t
  })

  it('asks for the passphrase to be removed first', () => {
    const t = scratch()
    const path = join(t.dir, 'enc')
    runOk('ssh-keygen', ['-t', 'ed25519', '-q', '-N', 'secret-passphrase', '-f', path])
    expect(() => parsePrivateKeyForImport(readFileSync(path, 'utf8'))).toThrow(/ssh-keygen -p -N/)
    try {
      parseOpenSshPrivateKey(new Uint8Array(4))
    } catch (error) {
      expect(error).toBeInstanceOf(PkiError)
    }
  })

  it('refuses a key whose public half does not belong to its secret half', async () => {
    const kv = await keyvault()
    const a = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair
    const b = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', a.privateKey))
    const other = new Uint8Array(await crypto.subtle.exportKey('raw', b.publicKey))
    // The uncompressed point (x || y) is the last 64 bytes of the encoding.
    pkcs8.set(other.subarray(1), pkcs8.byteLength - 64)
    await expect(kv.importPkcs8(pkcs8, 'ca_key:test:mismatch')).rejects.toMatchObject({ code: 'key_mismatch' })
  })
})

