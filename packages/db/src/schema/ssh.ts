import { sql } from 'drizzle-orm'
import { boolean, index, integer, pgEnum, pgTable, primaryKey, text, timestamp, uniqueIndex, uuid } from 'drizzle-orm/pg-core'
import { bytea, id, timestamps } from './columns'
import { sshGateways } from './ssh-gateways'
import { users } from './users'

/*
 * The keys certifly signs the SSH gateways' certificates with, host groups, hosts, access rules
 * and people's security keys. certifly only ever signs public keys; private keys of users and
 * hosts never reach it.
 */

export const sshCaSource = pgEnum('ssh_ca_source', ['generated', 'imported'])
export const sshKeyPolicy = pgEnum('ssh_key_policy', ['any', 'sk', 'sk_attested'])
export const cliLoginStatus = pgEnum('cli_login_status', ['pending', 'approved', 'denied'])
export const groupMemberSource = pgEnum('group_member_source', ['manual', 'oidc'])

/**
 * The SSH CA's keys. Hosts trust all of them; the one activated last signs (the oldest one while
 * none was). A second row exists only while the key is being replaced.
 */
export const sshCas = pgTable('ssh_cas', {
  id: id(),
  /** `ed25519`, `ecdsa-p256` or `rsa-4096`. */
  key_algorithm: text().notNull(),
  source: sshCaSource().notNull(),
  /** The CA public key as an authorized_keys line. */
  public_key: text().notNull(),
  fingerprint: text().notNull(),
  activated_at: timestamp({ withTimezone: true }),
  ...timestamps,
})

/**
 * The CA's private key, encrypted by the keyvault and bound to `ssh_ca_key:<ca_id>:<key_id>`.
 * The columns are the keyvault's EncryptedKeyRecord.
 */
export const sshCaKeys = pgTable(
  'ssh_ca_keys',
  {
    id: id(),
    ssh_ca_id: uuid()
      .notNull()
      .references(() => sshCas.id, { onDelete: 'cascade' }),
    algorithm: text().notNull(),
    public_key_spki: bytea().notNull(),
    alg: text().notNull(),
    kek_id: text().notNull(),
    wrapped_dek: bytea().notNull(),
    dek_iv: bytea().notNull(),
    dek_tag: bytea().notNull(),
    ciphertext: bytea().notNull(),
    iv: bytea().notNull(),
    tag: bytea().notNull(),
    ...timestamps,
  },
  (t) => [uniqueIndex('ssh_ca_keys_ca_idx').on(t.ssh_ca_id), index('ssh_ca_keys_kek_idx').on(t.kek_id)],
)

/** Rules for a set of hosts. */
export const sshHostGroups = pgTable(
  'ssh_host_groups',
  {
    id: id(),
    slug: text().notNull().unique(),
    name: text().notNull(),
    description: text().notNull().default(''),
    /** Domain patterns a host's names must match, e.g. `*.prod.corp`. */
    host_patterns: text().array().notNull().default([]),
    /** What a session may do, as OpenSSH extension names: `permit-pty`, `permit-port-forwarding`. */
    user_extensions: text().array().notNull().default([]),
    force_command: text(),
    /** Addresses and CIDRs people may connect to the gateway from; empty for anywhere. */
    source_address: text().array().notNull().default([]),
    key_policy: sshKeyPolicy().notNull().default('any'),
    /** The gateway people reach these hosts through; null while they are not behind one. */
    gateway_id: uuid().references(() => sshGateways.id, { onDelete: 'set null' }),
    /**
     * How long an approval in the browser also covers new sessions of the same person with the
     * same key from the same address. 0 asks for every session.
     */
    approval_ttl_seconds: integer().notNull().default(0),
    record_sessions: boolean().notNull().default(true),
    ...timestamps,
  },
  (t) => [index('ssh_host_groups_gateway_idx').on(t.gateway_id)],
)

/** Groups of people, managed in certifly; provider group names map members in at OIDC sign-in. */
export const groups = pgTable(
  'groups',
  {
    id: id(),
    name: text().notNull(),
    description: text().notNull().default(''),
    /** Group names at the identity provider whose members belong to this group. */
    provider_groups: text().array().notNull().default([]),
    ...timestamps,
  },
  (t) => [uniqueIndex('groups_name_lower_idx').on(sql`lower(${t.name})`)],
)

export const groupMembers = pgTable(
  'group_members',
  {
    group_id: uuid()
      .notNull()
      .references(() => groups.id, { onDelete: 'cascade' }),
    user_id: uuid()
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    /** `oidc` rows follow the provider's groups at each sign-in; `manual` rows are never touched by it, and adding a person by hand turns their `oidc` row into a `manual` one. */
    source: groupMemberSource().notNull().default('manual'),
    created_at: timestamp({ withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.group_id, t.user_id] }), index('group_members_user_idx').on(t.user_id)],
)

/** Which group may log in to a host group as whom. */
export const sshAccessRules = pgTable(
  'ssh_access_rules',
  {
    id: id(),
    host_group_id: uuid()
      .notNull()
      .references(() => sshHostGroups.id, { onDelete: 'cascade' }),
    group_id: uuid()
      .notNull()
      .references(() => groups.id, { onDelete: 'cascade' }),
    /** Fixed local login names. */
    logins: text().array().notNull().default([]),
    /** Members may also log in as their own username. */
    own_username: boolean().notNull().default(false),
    ...timestamps,
  },
  (t) => [uniqueIndex('ssh_access_rules_pair_idx').on(t.host_group_id, t.group_id), index('ssh_access_rules_group_idx').on(t.group_id)],
)

export const sshHosts = pgTable(
  'ssh_hosts',
  {
    id: id(),
    name: text().notNull(),
    host_group_id: uuid()
      .notNull()
      .references(() => sshHostGroups.id),
    hostnames: text().array().notNull(),
    /** Where the gateway connects to; the first host name when null. */
    address: text(),
    port: integer().notNull().default(22),
    /** Overrides the host group's setting. */
    record_sessions: boolean(),
    /** Host public keys as `<type> <base64>` lines. */
    public_keys: text().array().notNull(),
    /** Accounts of the operating system, reported when the host joined. Nobody gets one as their own username. */
    system_accounts: text().array().notNull().default([]),
    /** The last time it joined or a session was opened on it. */
    last_seen_at: timestamp({ withTimezone: true }),
    created_by_user_id: uuid().references(() => users.id, { onDelete: 'set null' }),
    ...timestamps,
  },
  (t) => [index('ssh_hosts_group_idx').on(t.host_group_id), uniqueIndex('ssh_hosts_name_lower_idx').on(sql`lower(${t.name})`)],
)

/** Single-use enrollment secrets for hosts. Only a hash is stored. */
export const sshJoinTokens = pgTable(
  'ssh_join_tokens',
  {
    id: id(),
    host_group_id: uuid()
      .notNull()
      .references(() => sshHostGroups.id, { onDelete: 'cascade' }),
    label: text().notNull().default(''),
    token_hash: text().notNull().unique(),
    last4: text().notNull(),
    expires_at: timestamp({ withTimezone: true }).notNull(),
    used_at: timestamp({ withTimezone: true }),
    host_id: uuid().references(() => sshHosts.id, { onDelete: 'set null' }),
    created_by_user_id: uuid().references(() => users.id, { onDelete: 'set null' }),
    ...timestamps,
  },
  (t) => [index('ssh_join_tokens_group_idx').on(t.host_group_id)],
)

/** A command-line sign-in waiting for the person to approve it in the browser. */
export const cliLogins = pgTable(
  'cli_logins',
  {
    id: id(),
    device_code_hash: text().notNull().unique(),
    /** Shown on both screens so the person can compare them. */
    user_code: text().notNull(),
    /** base64url SHA-256 of the code verifier the CLI keeps. */
    code_challenge: text().notNull(),
    machine_hostname: text().notNull(),
    machine_os: text().notNull(),
    status: cliLoginStatus().notNull().default('pending'),
    user_id: uuid().references(() => users.id, { onDelete: 'cascade' }),
    expires_at: timestamp({ withTimezone: true }).notNull(),
    last_poll_at: timestamp({ withTimezone: true }),
    /** The token was handed out; it is never given twice. */
    consumed_at: timestamp({ withTimezone: true }),
    ip: text(),
    created_at: timestamp({ withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('cli_logins_expires_idx').on(t.expires_at)],
)

/** A signed-in command-line client. Acts as the person, with a short life. Only a hash of the token is stored. */
export const cliSessions = pgTable(
  'cli_sessions',
  {
    id: id(),
    user_id: uuid()
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    token_hash: text().notNull().unique(),
    machine_hostname: text().notNull(),
    machine_os: text().notNull(),
    expires_at: timestamp({ withTimezone: true }).notNull(),
    last_used_at: timestamp({ withTimezone: true }),
    revoked_at: timestamp({ withTimezone: true }),
    created_at: timestamp({ withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('cli_sessions_user_idx').on(t.user_id), index('cli_sessions_expires_idx').on(t.expires_at)],
)

/**
 * Security keys (YubiKeys) a person registered for SSH, approved in the browser. Host groups
 * that require a security key only sign these. A fingerprint is registered once: a revoked key
 * stays here, so only restoring it brings it back.
 */
export const sshSecurityKeys = pgTable(
  'ssh_security_keys',
  {
    id: id(),
    user_id: uuid()
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text().notNull(),
    /** The public key as `<type> <base64>`. */
    public_key: text().notNull(),
    fingerprint: text().notNull(),
    /** The FIDO application the key was made for, e.g. `ssh:certifly`. */
    application: text().notNull(),
    /** Authenticator model from the attestation, lowercase hex; null without one. */
    aaguid: text(),
    /** Subject of the attestation certificate, for the audit trail. */
    attestation_subject: text(),
    /** The attestation chained to a Yubico root, for the challenge certifly gave out. */
    attested: boolean().notNull().default(false),
    /** Host name of the machine whose CLI registered it. */
    machine: text(),
    last_used_at: timestamp({ withTimezone: true }),
    revoked_at: timestamp({ withTimezone: true }),
    revoked_by_user_id: uuid().references(() => users.id, { onDelete: 'set null' }),
    ...timestamps,
  },
  (t) => [uniqueIndex('ssh_security_keys_fingerprint_idx').on(t.fingerprint), index('ssh_security_keys_user_idx').on(t.user_id, t.created_at)],
)

/**
 * Registering a security key: the CLI gets a challenge, makes the key with it and uploads the
 * public key and attestation; the person then approves it in the browser.
 */
export const sshSecurityKeyEnrollments = pgTable(
  'ssh_security_key_enrollments',
  {
    id: id(),
    user_id: uuid()
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    /** The CLI session that started it; only that session may upload and poll. */
    cli_session_id: uuid()
      .notNull()
      .references(() => cliSessions.id, { onDelete: 'cascade' }),
    /** 32 random bytes the CLI hands to `ssh-keygen -O challenge=`. Single use. */
    challenge: bytea().notNull(),
    /** Shown in the terminal and on the approval page so the person can compare them. */
    user_code: text().notNull(),
    machine_hostname: text().notNull(),
    machine_os: text().notNull(),
    status: cliLoginStatus().notNull().default('pending'),
    /** The uploaded key, until it is approved. */
    name: text(),
    public_key: text(),
    fingerprint: text(),
    application: text(),
    aaguid: text(),
    attestation_subject: text(),
    attested: boolean().notNull().default(false),
    submitted_at: timestamp({ withTimezone: true }),
    ssh_security_key_id: uuid().references(() => sshSecurityKeys.id, { onDelete: 'set null' }),
    expires_at: timestamp({ withTimezone: true }).notNull(),
    created_at: timestamp({ withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('ssh_security_key_enrollments_user_idx').on(t.user_id), index('ssh_security_key_enrollments_expires_idx').on(t.expires_at)],
)
