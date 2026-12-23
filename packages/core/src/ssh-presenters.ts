import type { schema } from '@certifly/db'
import type { CliLoginRow, CliSessionRow } from './cli-auth'
import type { GroupRow } from './groups'
import { sshSessionPolicy, sshGatewayPolicy, sshRecordingPolicy, sshUserKeyPolicy, type Actor, sshAccessPolicy, sshCaPolicy, sshHostGroupPolicy, sshHostPolicy, sshJoinTokenPolicy, sshSecurityKeyPolicy } from './policies'
import type { HostGroupAccess, SshAccessRuleListRow } from './ssh-access'
import type { SshCaListRow } from './ssh-cas'
import type { SshHostGroupListRow } from './ssh-host-groups'
import { securityKeyModel, type SshSecurityKeyEnrollmentRow, type SshSecurityKeyListRow, type SshSecurityKeyRow } from './ssh-security-keys'
import type { SshGatewayRow } from './ssh-gateways'
import type { SshRecordingRow } from './ssh-recordings'
import type { SshKeyOwner, SshUserKeyRow } from './ssh-user-keys'
import { sshSessionApprovalUrl, SSH_SESSION_POLL_SECONDS, type SshSessionListRow, type SshSessionRow, type SshSessionTarget } from './ssh-sessions'
import type { Context } from './context'
import type { SshHostListRow, SshJoinTokenListRow, SshJoinTokenRow } from './ssh-hosts'

type UserRow = typeof schema.users.$inferSelect
const iso = (date: Date | null) => date?.toISOString() ?? null

export function presentSshCa(actor: Actor, ca: SshCaListRow) {
  const can = sshCaPolicy.abilities(actor, undefined)
  return {
    id: ca.id,
    /** `current` signs, `next` was added to take over, `previous` signed before. */
    role: ca.role,
    key_algorithm: ca.key_algorithm,
    source: ca.source,
    public_key: ca.public_key,
    fingerprint: ca.fingerprint,
    activated_at: iso(ca.activated_at),
    created_at: ca.created_at.toISOString(),
    permissions: { ...can, update: can.update && ca.role !== 'current', delete: can.delete && ca.role !== 'current' },
  }
}

export function presentSshHostGroup(actor: Actor, group: SshHostGroupListRow) {
  return {
    id: group.id,
    slug: group.slug,
    name: group.name,
    description: group.description,
    host_patterns: group.host_patterns,
    user_extensions: group.user_extensions,
    force_command: group.force_command,
    source_address: group.source_address,
    key_policy: group.key_policy,
    gateway_id: group.gateway_id,
    approval_ttl_seconds: group.approval_ttl_seconds,
    record_sessions: group.record_sessions,
    host_count: group.host_count,
    rule_count: group.rule_count,
    created_at: group.created_at.toISOString(),
    permissions: sshHostGroupPolicy.abilities(actor, undefined),
  }
}

export function presentGroup(actor: Actor, group: GroupRow & { member_count: number }) {
  return {
    id: group.id,
    name: group.name,
    description: group.description,
    provider_groups: group.provider_groups,
    member_count: group.member_count,
    created_at: group.created_at.toISOString(),
    permissions: sshAccessPolicy.abilities(actor, undefined),
  }
}

export function presentGroupMember(actor: Actor, row: { user: UserRow; source: 'manual' | 'oidc'; added_at: Date }) {
  return {
    user_id: row.user.id,
    name: row.user.name,
    email: row.user.email,
    source: row.source,
    added_at: row.added_at.toISOString(),
    permissions: { delete: sshAccessPolicy.can(actor, 'manage', undefined) && row.source === 'manual' },
  }
}

export function presentSshAccessRule(actor: Actor, rule: SshAccessRuleListRow) {
  return {
    id: rule.id,
    host_group: rule.host_group,
    group: rule.group,
    logins: rule.logins,
    own_username: rule.own_username,
    created_at: rule.created_at.toISOString(),
    permissions: sshAccessPolicy.abilities(actor, undefined),
  }
}

export function presentSshHost(actor: Actor, host: SshHostListRow) {
  return {
    id: host.id,
    name: host.name,
    host_group: host.host_group,
    hostnames: host.hostnames,
    address: host.address,
    port: host.port,
    record_sessions: host.record_sessions,
    public_keys: host.public_keys,
    last_seen_at: iso(host.last_seen_at),
    system_accounts: host.system_accounts,
    created_at: host.created_at.toISOString(),
    permissions: sshHostPolicy.abilities(actor, undefined),
  }
}

export function presentJoinToken(actor: Actor, token: SshJoinTokenListRow | (SshJoinTokenRow & { host_group?: SshJoinTokenListRow['host_group']; host?: SshJoinTokenListRow['host'] }), secret?: string) {
  return {
    id: token.id,
    label: token.label,
    last4: token.last4,
    host_group: token.host_group ?? { id: token.host_group_id },
    host: token.host ?? null,
    created_by: ('created_by' in token ? token.created_by : null) ?? null,
    expires_at: token.expires_at.toISOString(),
    used_at: iso(token.used_at),
    created_at: token.created_at.toISOString(),
    /** Only in the answer that creates the token. */
    ...(secret ? { token: secret } : {}),
    permissions: sshJoinTokenPolicy.abilities(actor, undefined),
  }
}

/** What `ssh_access.get` returns. */
export function presentSshAccess(user: { id: string }, username: string, access: HostGroupAccess[]) {
  return {
    user: { id: user.id, username },
    host_groups: access.map((a) => ({
      id: a.host_group.id,
      slug: a.host_group.slug,
      name: a.host_group.name,
      logins: a.logins,
      key_policy: a.host_group.key_policy,
      extensions: a.host_group.user_extensions,
      host_patterns: a.host_group.host_patterns,
      /** Where people connect to; null when no gateway serves this host group. */
      gateway: a.gateway && { name: a.gateway.name, public_host: a.gateway.public_host, public_port: a.gateway.public_port, host_public_key: a.gateway.host_public_key },
    })),
  }
}

export function presentReachableHost(row: { host: typeof schema.sshHosts.$inferSelect; host_group: typeof schema.sshHostGroups.$inferSelect; logins: string[] }) {
  return {
    id: row.host.id,
    name: row.host.name,
    hostnames: row.host.hostnames,
    host_group: { id: row.host_group.id, slug: row.host_group.slug, name: row.host_group.name },
    logins: row.logins,
    last_seen_at: iso(row.host.last_seen_at),
  }
}

export function presentCliLogin(login: CliLoginRow) {
  return {
    id: login.id,
    user_code: login.user_code,
    machine: { hostname: login.machine_hostname, os: login.machine_os },
    status: login.status,
    expires_at: login.expires_at.toISOString(),
  }
}

export function presentCliSession(session: CliSessionRow, current: boolean) {
  return {
    id: session.id,
    machine: { hostname: session.machine_hostname, os: session.machine_os },
    created_at: session.created_at.toISOString(),
    expires_at: session.expires_at.toISOString(),
    last_used_at: iso(session.last_used_at),
    current,
    permissions: { delete: true },
  }
}

export function presentSshSecurityKey(actor: Actor, key: SshSecurityKeyListRow) {
  const active = !key.revoked_at
  return {
    id: key.id,
    user_id: key.user_id,
    name: key.name,
    public_key: key.public_key,
    fingerprint: key.fingerprint,
    application: key.application,
    model: securityKeyModel(key.aaguid, key.attested),
    attested: key.attested,
    machine: key.machine,
    created_at: key.created_at.toISOString(),
    last_used_at: iso(key.last_used_at),
    revoked_at: iso(key.revoked_at),
    revoked_by: key.revoked_by,
    permissions: {
      update: active && sshSecurityKeyPolicy.can(actor, 'update', key),
      revoke: active && sshSecurityKeyPolicy.can(actor, 'revoke', key),
      restore: !!key.revoked_at && sshSecurityKeyPolicy.can(actor, 'restore', key),
    },
  }
}

/** What the CLI learns about its newly registered key. */
export function presentRegisteredSecurityKey(key: SshSecurityKeyRow) {
  return { id: key.id, name: key.name, public_key: key.public_key, fingerprint: key.fingerprint, model: securityKeyModel(key.aaguid, key.attested), attested: key.attested }
}

export function presentSshSecurityKeyEnrollment(enrollment: SshSecurityKeyEnrollmentRow) {
  return {
    id: enrollment.id,
    status: enrollment.status,
    user_code: enrollment.user_code,
    machine: { hostname: enrollment.machine_hostname, os: enrollment.machine_os },
    name: enrollment.name,
    public_key: enrollment.public_key,
    fingerprint: enrollment.fingerprint,
    model: securityKeyModel(enrollment.aaguid, enrollment.attested),
    attested: enrollment.attested,
    expires_at: enrollment.expires_at.toISOString(),
  }
}

export function presentSshGateway(actor: Actor, gateway: SshGatewayRow, secret?: string) {
  return {
    id: gateway.id,
    name: gateway.name,
    public_host: gateway.public_host,
    public_port: gateway.public_port,
    source_addresses: gateway.source_addresses,
    host_public_key: gateway.host_public_key,
    enrolled: gateway.public_key !== null,
    version: gateway.version,
    last_seen_at: iso(gateway.last_seen_at),
    setup_token_expires_at: gateway.setup_token_used_at ? null : iso(gateway.setup_token_expires_at),
    created_at: gateway.created_at.toISOString(),
    /** Only in the answer that creates the token. */
    ...(secret ? { setup_token: secret } : {}),
    permissions: sshGatewayPolicy.abilities(actor, undefined),
  }
}

export function presentSshUserKey(actor: Actor, key: SshUserKeyRow) {
  return {
    id: key.id,
    name: key.name,
    public_key: key.public_key,
    fingerprint: key.fingerprint,
    last_used_at: iso(key.last_used_at),
    revoked_at: iso(key.revoked_at),
    created_at: key.created_at.toISOString(),
    permissions: {
      read: sshUserKeyPolicy.can(actor, 'read', key),
      revoke: !key.revoked_at && sshUserKeyPolicy.can(actor, 'revoke', key),
      restore: !!key.revoked_at && sshUserKeyPolicy.can(actor, 'restore', key),
    },
  }
}

export function presentSshSession(actor: Actor, session: SshSessionListRow) {
  const over = (session.status === 'pending' || session.status === 'approved') && session.expires_at <= new Date()
  return {
    id: session.id,
    status: over ? ('expired' as const) : session.status,
    user: session.user ?? (session.user_id ? { id: session.user_id } : null),
    host: { id: session.host_id, name: session.host_name },
    gateway: { id: session.gateway_id, name: session.gateway_name },
    login: session.login,
    fingerprint: session.fingerprint,
    source_ip: session.source_ip,
    client_version: session.client_version,
    recorded: session.recorded,
    approved_at: iso(session.approved_at),
    approved_by_session_id: session.approved_by_session_id,
    started_at: iso(session.started_at),
    end_requested_at: iso(session.end_requested_at),
    ended_at: iso(session.ended_at),
    end_reason: session.end_reason,
    created_at: session.created_at.toISOString(),
    permissions: sshSessionPolicy.abilities(actor, session),
  }
}

export function presentSshRecording(actor: Actor, recording: SshRecordingRow) {
  return {
    id: recording.id,
    session_id: recording.session_id,
    kind: recording.kind,
    size_bytes: recording.file_bytes,
    finished_at: iso(recording.finished_at),
    created_at: recording.created_at.toISOString(),
    permissions: sshRecordingPolicy.abilities(actor, undefined),
  }
}

/** What the approval page shows. */
export function presentSshSessionRequest(session: SshSessionRow) {
  return {
    id: session.id,
    status: session.status,
    user_code: session.user_code,
    host: { id: session.host_id, name: session.host_name },
    login: session.login,
    fingerprint: session.fingerprint,
    source_ip: session.source_ip,
    gateway: { id: session.gateway_id, name: session.gateway_name },
    expires_at: session.expires_at.toISOString(),
  }
}

/** The gateway's view of whose key it was shown. */
export function presentSshKeyOwner(owner: SshKeyOwner | null) {
  if (!owner) return null
  return { user: { id: owner.user.id, name: owner.user.name }, security_key: owner.security_key }
}

/** The gateway's view of a session it asked for. */
export function presentStartedSshSession(ctx: Context, session: SshSessionRow) {
  const pending = session.status === 'pending'
  return {
    session_id: session.id,
    status: session.status,
    host_name: session.host_name,
    login: session.login,
    approval: pending ? { url: sshSessionApprovalUrl(ctx, session.id), user_code: session.user_code, interval_seconds: SSH_SESSION_POLL_SECONDS } : null,
    expires_at: session.expires_at.toISOString(),
  }
}

export function presentSshSessionTarget(target: SshSessionTarget) {
  return {
    session_id: target.session.id,
    login: target.session.login,
    recorded: target.session.recorded,
    certificate: target.certificate,
    address: target.address,
    port: target.port,
    host_public_keys: target.host_public_keys,
    port_forwarding: target.port_forwarding,
  }
}
