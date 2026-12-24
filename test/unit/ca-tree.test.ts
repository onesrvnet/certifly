import { describe, expect, it } from 'vitest'

import type { CertificateAuthority } from '../../app/types/api'
import { caTree } from '../../app/utils/caTree'

const root = (not_after: string) => ({ subject: 'CN=Root', not_after, fingerprint_sha256: not_after, pem: '' })
const ca = (id: string, values: object) => ({ id, name: id, signing: 'external', parent_ca_id: null, chain_subjects: ['CN=Root'], outside_root: null, ...values }) as unknown as CertificateAuthority

describe('CA tree', () => {
  it('gives an outside root its certificate, the one that lasts longest after a renewal', () => {
    const rows = caTree([
      ca('a', { outside_root: root('2030-01-01T00:00:00.000Z') }),
      ca('b', { outside_root: root('2040-01-01T00:00:00.000Z') }),
      ca('c', { signing: 'internal', parent_ca_id: 'a', chain_subjects: [] }),
    ])
    expect(rows.map((row) => [row.kind, row.depth])).toEqual([['outside', 0], ['ca', 1], ['ca', 2], ['ca', 1]])
    expect(rows[0]).toMatchObject({ root: { not_after: '2040-01-01T00:00:00.000Z' } })
  })

  it('has no certificate for outside CAs between the root and certifly', () => {
    const rows = caTree([ca('a', { chain_subjects: ['CN=Middle', 'CN=Root'], outside_root: root('2030-01-01T00:00:00.000Z') })])
    expect(rows.slice(0, 2)).toMatchObject([{ subject: 'CN=Root', root: { subject: 'CN=Root' } }, { subject: 'CN=Middle', root: null }])
  })
})
