import { spawnSync } from 'node:child_process'
import { createSign, generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

/** A minimal identity provider: every code is good and belongs to the person in `claims`. */
export async function startProvider() {
  const dir = mkdtempSync(join(tmpdir(), 'certifly-oidc-'))
  const [key, cert] = [join(dir, 'key.pem'), join(dir, 'cert.pem')]
  spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'])
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const b64 = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url')
  let issuer = ''
  /** Who signs in next, and the client secret the provider accepts. */
  const state = { claims: { sub: 'person-1', email: 'admin@example.com', email_verified: true } as Record<string, unknown>, secret: 'secret' }
  const server = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, async (request, response) => {
    const answer = (body: object) => response.setHeader('content-type', 'application/json').end(JSON.stringify(body))
    if (request.url?.startsWith('/.well-known/')) {
      return answer({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks`, response_types_supported: ['code'], id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'] })
    }
    if (request.url?.startsWith('/authorize')) {
      const query = new URL(request.url, issuer).searchParams
      return response.writeHead(302, { location: `${query.get('redirect_uri')}?code=c&state=${query.get('state')}` }).end()
    }
    if (request.url === '/jwks') return answer({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k', alg: 'RS256', use: 'sig' }] })
    let body = ''
    for await (const chunk of request) body += chunk
    if (new URLSearchParams(body).get('client_secret') !== state.secret) {
      return response.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'invalid_client' }))
    }
    const now = Math.floor(Date.now() / 1000)
    const token = `${b64({ alg: 'RS256', kid: 'k' })}.${b64({ iss: issuer, aud: 'certifly', iat: now, exp: now + 300, ...state.claims })}`
    return answer({ access_token: 'a', token_type: 'bearer', id_token: `${token}.${createSign('RSA-SHA256').update(token).sign(privateKey, 'base64url')}` })
  })
  await new Promise<void>((resolve) => server.listen(0, resolve))
  issuer = `https://localhost:${(server.address() as AddressInfo).port}`
  return {
    issuer,
    cert,
    state,
    env: { OIDC_ISSUER: issuer, OIDC_CLIENT_ID: 'certifly', OIDC_CLIENT_SECRET: 'secret', NODE_EXTRA_CA_CERTS: cert },
    close: () => {
      server.close()
      rmSync(dir, { recursive: true, force: true })
    },
  }
}
