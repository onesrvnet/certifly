import { readdirSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const root = fileURLToPath(new URL('../..', import.meta.url))
const texts = JSON.parse(readFileSync(`${root}/i18n/locales/en.json`, 'utf8')) as Record<string, unknown>

const has = (key: string) => key.split('.').reduce<unknown>((at, part) => (at && typeof at === 'object' ? (at as Record<string, unknown>)[part] : undefined), texts) !== undefined

describe('texts', () => {
  it('has every text the app names, so no page shows a raw key', () => {
    const missing: string[] = []
    for (const file of readdirSync(`${root}/app`, { recursive: true, encoding: 'utf8' })) {
      if (!/\.(vue|ts)$/.test(file)) continue
      const source = readFileSync(`${root}/app/${file}`, 'utf8')
      const names = [
        ...source.matchAll(/(?:\bt\(|titleKey:\s*|keypath=)\s*['"]([a-zA-Z][\w]*(?:\.\w+)+)['"]/g),
        // The fixed part of a composed name, such as `roles` in `roles.${role}`.
        ...source.matchAll(/\bt\(`([\w.]+)\.\$\{/g),
      ]
      for (const [, key] of names) if (!has(key!)) missing.push(`${file}: ${key}`)
    }
    expect(missing).toEqual([])
  })
})
