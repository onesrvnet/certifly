import { setup } from '@nuxt/test-utils/e2e'
import { afterAll, beforeEach, describe, expect, it } from 'vitest'
import { Client, resetState, serverOptions } from '../helpers'
import { startProvider } from '../support/oidc'

describe('signing in with an identity provider', async () => {
  const oidc = await startProvider()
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
