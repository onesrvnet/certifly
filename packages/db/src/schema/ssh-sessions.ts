import { bigint, boolean, index, integer, pgEnum, pgTable, text, timestamp, uuid } from 'drizzle-orm/pg-core'
import { bytea, id, timestamps } from './columns'
import { sshHostGroups, sshHosts } from './ssh'
import { sshGateways } from './ssh-gateways'
import { users } from './users'

export const sshSessionStatus = pgEnum('ssh_session_status', ['pending', 'approved', 'denied', 'active', 'ended'])

/**
 * One connection of a person to a host through a gateway, from the request to its end. The
 * names are copied, so the record still says what happened after a host or gateway is gone.
 */
export const sshSessions = pgTable(
  'ssh_sessions',
  {
    id: id(),
    gateway_id: uuid().references(() => sshGateways.id, { onDelete: 'set null' }),
    gateway_name: text().notNull(),
    user_id: uuid().references(() => users.id, { onDelete: 'set null' }),
    host_id: uuid().references(() => sshHosts.id, { onDelete: 'set null' }),
    host_name: text().notNull(),
    host_group_id: uuid().references(() => sshHostGroups.id, { onDelete: 'set null' }),
    /** The local account on the host. */
    login: text().notNull(),
    /** The key the person signed in to the gateway with. */
    public_key: text().notNull(),
    fingerprint: text().notNull(),
    source_ip: text().notNull(),
    client_version: text(),
    status: sshSessionStatus().notNull().default('pending'),
    /** Shown in the terminal and in the browser so the person can compare them. */
    user_code: text().notNull(),
    /** A session that has not connected by then never will. */
    expires_at: timestamp({ withTimezone: true }).notNull(),
    approved_at: timestamp({ withTimezone: true }),
    /** The earlier session whose approval was still good, when the person was not asked again. */
    approved_by_session_id: uuid(),
    /** Whether the gateway has to record it, settled when it connects. */
    recorded: boolean().notNull().default(false),
    /** Serial of the certificate the gateway logged in to the host with. */
    certificate_serial: text(),
    /** How the person's client and the gateway agreed on keys, and the gateway and the host. Null until the gateway says. */
    client_key_exchange: text(),
    host_key_exchange: text(),
    started_at: timestamp({ withTimezone: true }),
    /** The gateway learns this at its next sync and closes the connection. */
    end_requested_at: timestamp({ withTimezone: true }),
    ended_at: timestamp({ withTimezone: true }),
    end_reason: text(),
    ...timestamps,
  },
  (t) => [
    index('ssh_sessions_created_idx').on(t.created_at, t.id),
    index('ssh_sessions_user_idx').on(t.user_id, t.created_at),
    index('ssh_sessions_host_idx').on(t.host_id, t.created_at),
    index('ssh_sessions_gateway_idx').on(t.gateway_id, t.status),
  ],
)

/** What a recording is of. */
export const sshRecordingKind = pgEnum('ssh_recording_kind', ['shell', 'command', 'sftp', 'port_forwarding'])

/**
 * What one channel of a session showed, as an asciicast in encrypted chunks. The chunks are a
 * file in the recordings directory named after the id; the key here is wrapped by the keyvault
 * and bound to `ssh_recording:<id>`.
 */
export const sshRecordings = pgTable(
  'ssh_recordings',
  {
    id: id(),
    session_id: uuid()
      .notNull()
      .references(() => sshSessions.id),
    kind: sshRecordingKind().notNull().default('shell'),
    /** Length of the file. Whatever lies beyond it is left over from a write that did not finish. */
    file_bytes: bigint({ mode: 'number' }).notNull().default(0),
    chunk_count: integer().notNull().default(0),
    kek_id: text().notNull(),
    wrapped_dek: bytea().notNull(),
    dek_iv: bytea().notNull(),
    dek_tag: bytea().notNull(),
    /** The gateway sent everything; null for one that broke off. */
    finished_at: timestamp({ withTimezone: true }),
    ...timestamps,
  },
  (t) => [index('ssh_recordings_session_idx').on(t.session_id, t.created_at), index('ssh_recordings_created_idx').on(t.created_at), index('ssh_recordings_kek_idx').on(t.kek_id)],
)
