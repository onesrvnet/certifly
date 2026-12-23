import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

const root = fileURLToPath(new URL('../..', import.meta.url))

/** The installer with stand-ins for Docker, the network and root, in a folder of its own. */
describe('install.sh', () => {
  let home: string
  let dir: string
  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'certifly-install-'))
    dir = join(home, 'certifly')
    mkdirSync(join(home, 'bin'))
    const stub = (name: string, body: string) => {
      writeFileSync(join(home, 'bin', name), `#!/bin/sh\n${body}\n`)
      chmodSync(join(home, 'bin', name), 0o755)
    }
    stub('docker', `echo "$*" >>"${home}/docker.log"\ncase "$*" in "$FAIL_ON"*) [ -n "$FAIL_ON" ] && exit 1 ;; esac\ncase "$*" in *pg_dump*) echo dump ;; esac`)
    stub('sudo', 'exec "$@"')
    // The files come from this checkout; the health check of the public address never answers.
    stub('curl', `for last; do :; done\nout=""\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done\ncase "$last" in https://files.test/*) cp "${root}/\${last#https://files.test/}" "$out" ;; *) exit 22 ;; esac`)
  })
  afterEach(() => rmSync(home, { recursive: true, force: true }))

  function run(env: Record<string, string> = {}) {
    const result = spawnSync('sh', [], {
      input: readFileSync(join(root, 'install.sh')),
      encoding: 'utf8',
      env: { PATH: `${home}/bin:${process.env.PATH}`, HOME: home, CERTIFLY_DIR: dir, CERTIFLY_BASE: 'https://files.test', CERTIFLY_TRIES: '1', CERTIFLY_DOMAIN: 'pki.example.com', CERTIFLY_HTTPS: 'letsencrypt', FAIL_ON: '', ...env },
    })
    return { status: result.status, out: result.stdout + result.stderr }
  }
  const settings = () => Object.fromEntries([...readFileSync(join(dir, '.env'), 'utf8').matchAll(/^([A-Z_]+)=(.*)$/gm)].map(([, key, value]) => [key, value]))
  const calls = () => readFileSync(join(home, 'docker.log'), 'utf8')

  it('creates private settings with fresh secrets, starts certifly and shows the key and the link', () => {
    const { status, out } = run({ CERTIFLY_DOMAIN: 'https://PKI.example.com/' })
    expect(out).toContain('certifly is running')
    expect(status).toBe(0)
    const env = settings()
    expect(env).toMatchObject({ URL: 'https://pki.example.com', CERTIFLY_DOMAIN: 'pki.example.com', COMPOSE_FILE: 'compose.yml:compose.caddy.yml', TRUST_PROXY: 'true' })
    expect(env.SECRET_KEY).toMatch(/^[0-9a-f]{64}$/)
    expect(env.CERTIFLY_MASTER_KEY).toMatch(/^[0-9a-f]{64}$/)
    expect(new Set([env.SECRET_KEY, env.CERTIFLY_MASTER_KEY, env.POSTGRES_PASSWORD, env.SETUP_TOKEN]).size).toBe(4)
    expect(statSync(join(dir, '.env')).mode & 0o777).toBe(0o600)
    expect(out).toContain(env.CERTIFLY_MASTER_KEY)
    expect(out).toContain(`https://pki.example.com/setup?token=${env.SETUP_TOKEN}`)
    expect(out).toContain('does not answer yet')
    expect(existsSync(join(dir, 'docker/Caddyfile'))).toBe(true)
    // Command lines are visible to every user of the server.
    expect(calls()).not.toContain(env.CERTIFLY_MASTER_KEY)
  })

  it('leaves Caddy out behind another proxy', () => {
    const { out } = run({ CERTIFLY_HTTPS: 'proxy' })
    expect(settings().COMPOSE_FILE).toBe('compose.yml')
    expect(out).toContain('http://127.0.0.1:3000')
  })

  it('updates without touching settings, after saving the database', () => {
    run()
    const before = readFileSync(join(dir, '.env'), 'utf8')
    rmSync(join(home, 'docker.log'))
    const { status, out } = run({ CERTIFLY_YES: '1', CERTIFLY_DOMAIN: 'other.example.com' })
    expect(status).toBe(0)
    expect(readFileSync(join(dir, '.env'), 'utf8')).toBe(before)
    const [backup] = readdirSync(join(dir, 'backups'))
    expect(readFileSync(join(dir, 'backups', backup!), 'utf8')).toBe('dump\n')
    expect(statSync(join(dir, 'backups', backup!)).mode & 0o777).toBe(0o600)
    expect(calls().indexOf('pg_dump')).toBeLessThan(calls().indexOf('compose pull'))
    expect(out).not.toContain(settings().CERTIFLY_MASTER_KEY)
  })

  it('keeps its last five backups, and every file it did not make', () => {
    run()
    const backups = join(dir, 'backups')
    mkdirSync(backups)
    const own = [1, 2, 3, 4, 5, 6].map((day) => `2020-01-0${day}-120000.dump`)
    for (const name of [...own, 'before-move.dump', '2020-01-01.dump']) writeFileSync(join(backups, name), 'x')
    // An update that fails may need any of them.
    expect(run({ CERTIFLY_YES: '1', FAIL_ON: 'compose pull' }).status).toBe(1)
    expect(readdirSync(backups)).toEqual(expect.arrayContaining(own))
    for (const name of readdirSync(backups)) if (!name.startsWith('2020') && name !== 'before-move.dump') rmSync(join(backups, name))
    expect(run({ CERTIFLY_YES: '1' }).status).toBe(0)
    const left = readdirSync(backups)
    expect(left).toEqual(expect.arrayContaining([...own.slice(2), 'before-move.dump', '2020-01-01.dump']))
    expect(left).toHaveLength(7)
  })

  it('does not update when the database cannot be saved', () => {
    run()
    rmSync(join(home, 'docker.log'))
    const { status, out } = run({ CERTIFLY_YES: '1', FAIL_ON: 'compose exec' })
    expect(status).toBe(1)
    expect(out).toContain('nothing was updated')
    expect(readdirSync(join(dir, 'backups'))).toEqual([])
    expect(calls()).not.toContain('compose pull')
  })

  it('starts over after a failed download, but never drops a key that may be in use', () => {
    expect(run({ FAIL_ON: 'compose pull' }).status).toBe(1)
    expect(existsSync(join(dir, '.env'))).toBe(false)
    const { status, out } = run({ FAIL_ON: 'compose up' })
    expect(status).toBe(1)
    expect(out).toContain('did not start')
    expect(settings().CERTIFLY_MASTER_KEY).toMatch(/^[0-9a-f]{64}$/)
  })

  it('refuses what is no domain, and says what is missing without a running Docker', () => {
    for (const domain of ['localhost', 'a b.example.com', 'x.example.com\nSECRET_KEY=1', '$(id).example.com']) {
      expect(run({ CERTIFLY_DOMAIN: domain }).out).toContain('is not a domain name')
    }
    expect(run({ FAIL_ON: 'info' }).out).toContain('not running')
    expect(existsSync(join(dir, '.env'))).toBe(false)
  })
})
