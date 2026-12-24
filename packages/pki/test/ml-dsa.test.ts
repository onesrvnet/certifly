import { X509Certificate } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  buildCaCsr,
  buildCrl,
  buildLeafCertificate,
  buildPkcs12,
  buildPkcs7CertsOnly,
  buildRootCertificate,
  generateLeafKeyPair,
  inspectCertificate,
  leafPrivateKeyToPem,
  parseCsr,
  publicKeySpki,
  signIntermediate,
  validateImportedCaCertificate,
  type IssuedCertificate,
} from '../src/index'
import { caKey, daysFromNow, openssl, opensslOk, OPENSSL_VERSION, SKIP_OPENSSL_REASON, tempDir } from './helpers'

// ML-DSA came to OpenSSL with 3.5.
const [major = 0, minor = 0] = (OPENSSL_VERSION?.match(/^OpenSSL (\d+)\.(\d+)/) ?? []).slice(1).map(Number)
const HAS_ML_DSA = major > 3 || (major === 3 && minor >= 5)

const urls = { crl_urls: ['http://pki.example.test/crl'], ca_issuer_urls: ['http://pki.example.test/ca'] }

describe('ML-DSA-65 certificates', { timeout: 60_000 }, () => {
  let rootKey: Awaited<ReturnType<typeof caKey>>
  let issuingKey: Awaited<ReturnType<typeof caKey>>
  let root: IssuedCertificate
  let issuing: IssuedCertificate
  const tmp = tempDir()
  afterAll(tmp.cleanup)

  beforeAll(async () => {
    rootKey = await caKey('ml-dsa-65')
    issuingKey = await caKey('ml-dsa-65')
    root = await buildRootCertificate({ signer: rootKey.signer, public_key_spki: rootKey.public_key_spki, subject: 'CN=PQ Root', not_after: daysFromNow(3650), path_length: 1 })
    issuing = await signIntermediate({
      issuer_certificate: root.der,
      signer: rootKey.signer,
      public_key_spki: issuingKey.public_key_spki,
      subject: 'CN=PQ Issuing',
      not_after: daysFromNow(1825),
      path_length: 0,
      name_constraints: null,
      ...urls,
    })
  })

  const leaf = (public_key_spki: Uint8Array, key_usages: ('digital_signature' | 'key_agreement' | 'key_encipherment')[] = ['digital_signature']) =>
    buildLeafCertificate({
      issuer_certificate: issuing.der,
      signer: issuingKey.signer,
      public_key_spki,
      sans: [{ type: 'dns', value: 'web.example.test' }],
      key_usages,
      extended_key_usages: ['server_auth'],
      not_after: daysFromNow(90),
      ...urls,
    })

  it('describes the key and names it in the certificate', async () => {
    const info = await inspectCertificate(issuing.der)
    expect(info.public_key).toMatchObject({ type: 'ml-dsa', key_algorithm: 'ml-dsa-65', bits: null })
    expect(info.key_usages).toEqual(['digital_signature', 'key_cert_sign', 'crl_sign'])
  })

  it('only lets an ML-DSA key sign', async () => {
    const pair = await generateLeafKeyPair('ml-dsa-65')
    const spki = await publicKeySpki(pair.publicKey)
    await expect(leaf(spki, ['digital_signature', 'key_agreement'])).rejects.toMatchObject({ code: 'invalid_input' })
    await expect(leaf(spki, ['key_encipherment'])).rejects.toMatchObject({ code: 'invalid_input' })
  })

  it('round-trips a CA CSR, refuses a tampered one and accepts the signed certificate', async () => {
    const key = await caKey('ml-dsa-65')
    const csr = await buildCaCsr({ signer: key.signer, public_key_spki: key.public_key_spki, subject: 'CN=PQ External', path_length: 0, name_constraints: null })
    expect(await parseCsr(csr.pem)).toMatchObject({ signature_algorithm: 'ML-DSA-65', public_key: { key_algorithm: 'ml-dsa-65' } })
    const broken = new Uint8Array(csr.der)
    broken[broken.length - 10]! ^= 1
    await expect(parseCsr(broken)).rejects.toMatchObject({ code: 'csr_signature_invalid' })

    const signed = await signIntermediate({ issuer_certificate: root.der, signer: rootKey.signer, public_key_spki: key.public_key_spki, subject: 'CN=PQ External', not_after: daysFromNow(100), path_length: 0, name_constraints: null, ...urls })
    const expected = { public_key_spki: key.public_key_spki, path_length: 0, subject: 'CN=PQ External', name_constraints: false }
    expect(await validateImportedCaCertificate(signed.der, [root.der], expected)).toMatchObject({ ok: true, errors: [] })
    const other = await validateImportedCaCertificate(signed.der, [root.der], { ...expected, public_key_spki: issuingKey.public_key_spki })
    expect(other.errors.map((e) => e.code)).toContain('public_key_mismatch')
  })

  it('lets a classical root sign an ML-DSA CA', async () => {
    const classical = await caKey('ecdsa-p384')
    const old = await buildRootCertificate({ signer: classical.signer, public_key_spki: classical.public_key_spki, subject: 'CN=Old Root', not_after: daysFromNow(3650), path_length: 1 })
    const mixed = await signIntermediate({ issuer_certificate: old.der, signer: classical.signer, public_key_spki: issuingKey.public_key_spki, subject: 'CN=PQ Issuing', not_after: daysFromNow(1825), path_length: 0, name_constraints: null, ...urls })
    expect(new X509Certificate(mixed.pem).verify(new X509Certificate(old.pem).publicKey)).toBe(true)
  })

  describe.skipIf(!HAS_ML_DSA)(`against OpenSSL${HAS_ML_DSA ? '' : ` (${OPENSSL_VERSION ? 'older than 3.5' : SKIP_OPENSSL_REASON})`}`, () => {
    it('verifies a chain, a CRL, an OpenSSL CSR and the downloads', async () => {
      const run = (...args: string[]) => opensslOk(args, { cwd: tmp.dir })
      const pair = await generateLeafKeyPair('ml-dsa-65')
      const cert = await leaf(await publicKeySpki(pair.publicKey))
      tmp.write('root.pem', root.pem)
      tmp.write('issuing.pem', issuing.pem)
      tmp.write('leaf.pem', cert.pem)
      run('verify', '-x509_strict', '-CAfile', 'root.pem', '-untrusted', 'issuing.pem', '-purpose', 'sslserver', 'leaf.pem')
      const text = run('x509', '-in', 'leaf.pem', '-noout', '-text')
      expect(text).toMatch(/Signature Algorithm: ML-DSA-65/)
      expect(text).toMatch(/Public Key Algorithm: ML-DSA-65/)

      const crl = await buildCrl({
        issuer_certificate: issuing.der,
        signer: issuingKey.signer,
        crl_number: 1,
        this_update: new Date(Date.now() - 60_000),
        next_update: daysFromNow(7),
        entries: [{ serial: cert.serial, revoked_at: new Date(Date.now() - 30_000) }],
      })
      tmp.write('crl.pem', crl.pem)
      const revoked = openssl(['verify', '-crl_check', '-CAfile', 'root.pem', '-untrusted', 'issuing.pem', '-CRLfile', 'crl.pem', 'leaf.pem'], { cwd: tmp.dir })
      expect(revoked.stdout + revoked.stderr).toMatch(/certificate revoked/)

      tmp.write('key.pem', await leafPrivateKeyToPem(pair.privateKey))
      expect(run('pkey', '-in', 'key.pem', '-pubout')).toBe(run('x509', '-in', 'leaf.pem', '-noout', '-pubkey'))
      tmp.write('leaf.p12', await buildPkcs12({ private_key: pair.privateKey, certificate: cert.der, chain: [issuing.der, root.der], password: 'test-password' }))
      const opened = run('pkcs12', '-in', 'leaf.p12', '-passin', 'pass:test-password', '-nodes')
      expect(opened.match(/BEGIN CERTIFICATE/g)).toHaveLength(3)
      expect(opened).toContain('BEGIN PRIVATE KEY')
      tmp.write('bundle.p7', buildPkcs7CertsOnly([issuing.der, root.der]))
      expect(run('pkcs7', '-inform', 'DER', '-in', 'bundle.p7', '-print_certs').match(/BEGIN CERTIFICATE/g)).toHaveLength(2)

      run('req', '-new', '-newkey', 'ML-DSA-65', '-nodes', '-keyout', 'theirs.key', '-out', 'theirs.csr', '-subj', '/CN=theirs', '-addext', 'subjectAltName=DNS:theirs.example.test')
      const csr = await parseCsr(run('req', '-in', 'theirs.csr'))
      expect(csr).toMatchObject({ signature_algorithm: 'ML-DSA-65', sans: [{ type: 'dns', value: 'theirs.example.test' }] })
      run('req', '-new', '-newkey', 'ML-DSA-44', '-nodes', '-keyout', 'small.key', '-out', 'small.csr', '-subj', '/CN=small')
      await expect(parseCsr(run('req', '-in', 'small.csr'))).rejects.toMatchObject({ code: 'unsupported_key' })
    })
  })
})
