import { spawnSync } from 'node:child_process'
import { createSign, generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setup } from '@nuxt/test-utils/e2e'
import { afterAll, beforeEach, describe, expect, it } from 'vitest'
import { Client, resetState, serverOptions } from '../helpers'

/** A minimal identity provider: every code is good and belongs to the same person. */
async function provider() {
  const dir = mkdtempSync(join(tmpdir(), 'certifly-oidc-'))
  const [key, cert] = [join(dir, 'key.pem'), join(dir, 'cert.pem')]
  spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'])
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const b64 = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url')
  let issuer = ''
  const server = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (request, response) => {
    const answer = (body: object) => response.setHeader('content-type', 'application/json').end(JSON.stringify(body))
    if (request.url?.startsWith('/.well-known/')) {
      return answer({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks`, response_types_supported: ['code'], id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'] })
    }
    if (request.url === '/jwks') return answer({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k', alg: 'RS256', use: 'sig' }] })
    const now = Math.floor(Date.now() / 1000)
    const body = `${b64({ alg: 'RS256', kid: 'k' })}.${b64({ iss: issuer, aud: 'certifly', sub: 'person-1', iat: now, exp: now + 300, email: 'admin@example.com', email_verified: true })}`
    return answer({ access_token: 'a', token_type: 'bearer', id_token: `${body}.${createSign('RSA-SHA256').update(body).sign(privateKey, 'base64url')}` })
  })
  await new Promise<void>((resolve) => server.listen(0, resolve))
  issuer = `https://localhost:${(server.address() as AddressInfo).port}`
  return {
    env: { OIDC_ISSUER: issuer, OIDC_CLIENT_ID: 'certifly', OIDC_CLIENT_SECRET: 'secret', NODE_EXTRA_CA_CERTS: cert },
    close: () => {
      server.close()
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

describe('signing in with an identity provider', async () => {
  const oidc = await provider()
  afterAll(() => oidc.close())
  await setup({ ...serverOptions, env: oidc.env })
  beforeEach(resetState)

  /** Sign in the way a browser does and return where the person ends up. */
  async function signIn(start: string, client = new Client(), wrongState = false) {
    const to = new URL((await client.get(start)).headers.get('location')!)
    const back = await client.get(`/auth/oidc/callback?code=c&state=${wrongState ? 'other' : to.searchParams.get('state')}`)
    return back.headers.get('location')
  }

  it('goes on to the page the person wanted, inside this app only', async () => {
    const client = new Client()
    const page = '/ssh/sessions/1/approve?x=1'
    expect(await signIn(`/auth/oidc?redirect=${encodeURIComponent(page)}`, client)).toBe(page)
    expect((await client.rpc('sessions.get')).status).toBe(200)
    expect(await signIn('/auth/oidc')).toBe('/')
    for (const away of ['//evil.example', 'https://evil.example/', '/\\evil.example', '/\t/evil.example']) expect(await signIn(`/auth/oidc?redirect=${encodeURIComponent(away)}`)).toBe('/')
  })

  it('keeps the page when signing in failed, so another try still gets there', async () => {
    expect(await signIn('/auth/oidc?redirect=%2Fssh%2Fhosts', undefined, true)).toBe('/login?redirect=%2Fssh%2Fhosts&error=oidc_failed')
  })
})
