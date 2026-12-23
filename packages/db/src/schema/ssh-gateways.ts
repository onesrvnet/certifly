import { sql } from 'drizzle-orm'
import { index, integer, pgTable, text, timestamp, uniqueIndex, uuid } from 'drizzle-orm/pg-core'
import { id, timestamps } from './columns'
import { users } from './users'

/**
 * A program people connect to with SSH. It checks who they are, asks certifly whether they may
 * reach a host and opens the connection there. It proves itself with its own key, registered
 * once with a setup token; after that it signs in for short-lived access tokens.
 */
export const sshGateways = pgTable(
  'ssh_gateways',
  {
    id: id(),
    name: text().notNull(),
    /** The name or address people connect to. */
    public_host: text().notNull(),
    public_port: integer().notNull(),
    /** Addresses and CIDRs the gateway reaches hosts from; its certificates only work from these. */
    source_addresses: text().array().notNull(),
    /** The one-time setup token; only its hash is stored. */
    setup_token_hash: text().unique(),
    setup_token_expires_at: timestamp({ withTimezone: true }),
    setup_token_used_at: timestamp({ withTimezone: true }),
    /** The key the gateway signs in to certifly with, as `<type> <base64>`; null until it was set up. */
    public_key: text(),
    /** The host key people see when they connect, so certifly can show its fingerprint. */
    host_public_key: text(),
    version: text(),
    /** The time in the last accepted sign-in statement. Only later ones are accepted, so none works twice. */
    last_statement_at: timestamp({ withTimezone: true }),
    access_token_hash: text().unique(),
    access_token_expires_at: timestamp({ withTimezone: true }),
    last_seen_at: timestamp({ withTimezone: true }),
    created_by_user_id: uuid().references(() => users.id, { onDelete: 'set null' }),
    ...timestamps,
  },
  (t) => [uniqueIndex('ssh_gateways_name_lower_idx').on(sql`lower(${t.name})`)],
)

/**
 * Ordinary SSH keys people sign in to a gateway with. Security keys are registered apart, with
 * their attestation. A fingerprint is registered once and belongs to one person: a revoked key
 * stays here, so only restoring it brings it back.
 */
export const sshUserKeys = pgTable(
  'ssh_user_keys',
  {
    id: id(),
    user_id: uuid()
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text().notNull(),
    /** The public key as `<type> <base64>`. */
    public_key: text().notNull(),
    fingerprint: text().notNull(),
    last_used_at: timestamp({ withTimezone: true }),
    revoked_at: timestamp({ withTimezone: true }),
    revoked_by_user_id: uuid().references(() => users.id, { onDelete: 'set null' }),
    ...timestamps,
  },
  (t) => [uniqueIndex('ssh_user_keys_fingerprint_idx').on(t.fingerprint), index('ssh_user_keys_user_idx').on(t.user_id, t.created_at)],
)
