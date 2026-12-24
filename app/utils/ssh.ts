import type { SshHostGroup, SshHostGroupSettings } from '~/types/api'

export type SshKeyPolicy = NonNullable<SshHostGroupSettings['key_policy']>
export const SSH_KEY_POLICIES: SshKeyPolicy[] = ['any', 'sk', 'sk_attested']

/** The extensions the host group form has a switch for, as OpenSSH names them. */
export const SSH_FORM_EXTENSIONS = ['permit-pty', 'permit-port-forwarding'] as const

/** Where a host keeps the CA keys it accepts gateways from; the join script writes the same file. */
export const SSH_CA_FILE = '/etc/ssh/certifly_ca.pub'

/** The command that sets up a host and registers it, run on the host itself. */
export const sshJoinCommand = (origin: string, token: string) => `curl -fsSL ${origin}/api/pki/ssh/join.sh | sudo sh -s -- ${token}`

/** The command that downloads and installs a gateway, run on its server. */
export const sshGatewayCommand = (origin: string, token: string) => `curl -fsSL ${origin}/api/pki/ssh/gateway.sh | sudo sh -s -- ${token}`

type Translate = (key: string, params?: Record<string, unknown>) => string

/** "90 d", "8 h", "3 h 12 min", "30 min": a length of time in whole units. */
export function durationLabel(seconds: number, t: Translate): string {
  const total = Math.max(0, Math.round(seconds))
  const days = Math.floor(total / DAY_SECONDS)
  if (days >= 1 && total % DAY_SECONDS === 0) return t('ssh.duration.days', { count: days })
  const hours = Math.floor(total / 3600)
  const minutes = Math.floor((total % 3600) / 60)
  if (hours >= 1 && minutes === 0) return t('ssh.duration.hours', { count: hours })
  if (hours >= 1) return `${t('ssh.duration.hours', { count: hours })} ${t('ssh.duration.minutes', { count: minutes })}`
  return t('ssh.duration.minutes', { count: Math.max(1, minutes) })
}

/** How far away a point in time is, negative once it has passed. */
export const secondsUntil = (iso: string, now = Date.now()) => Math.round((new Date(iso).getTime() - now) / 1000)

/** What the host group form edits. */
export interface HostGroupFormState {
  name: string
  slug: string
  host_patterns: string[]
  key_policy: SshKeyPolicy
  /** Every extension, also ones the form has no switch for, so saving keeps them. */
  user_extensions: string[]
  force_command: string
  source_address: string[]
  /** Empty when no gateway serves the group. */
  gateway_id: string
  /** How long an approval counts for further connections; 0 asks every time. */
  approval_hours: number
  record_sessions: boolean
}

export function emptyHostGroupForm(): HostGroupFormState {
  return {
    name: '',
    slug: '',
    host_patterns: [],
    key_policy: 'any',
    user_extensions: ['permit-pty'],
    force_command: '',
    source_address: [],
    gateway_id: '',
    approval_hours: 0,
    record_sessions: true,
  }
}

export function hostGroupFormFrom(group: SshHostGroup): HostGroupFormState {
  return {
    name: group.name,
    slug: group.slug,
    host_patterns: [...group.host_patterns],
    key_policy: group.key_policy,
    user_extensions: [...group.user_extensions],
    force_command: group.force_command ?? '',
    source_address: [...group.source_address],
    gateway_id: group.gateway_id ?? '',
    approval_hours: group.approval_ttl_seconds / 3600,
    record_sessions: group.record_sessions,
  }
}

/** The settings part of the request body, shared by create and update. */
export function hostGroupSettings(form: HostGroupFormState): SshHostGroupSettings {
  return {
    host_patterns: form.host_patterns,
    user_extensions: form.user_extensions,
    force_command: form.force_command.trim() || null,
    source_address: form.source_address,
    key_policy: form.key_policy,
    gateway_id: form.gateway_id || null,
    approval_ttl_seconds: Math.round(form.approval_hours * 3600),
    record_sessions: form.record_sessions,
  }
}

export type HostGroupField = 'name' | 'slug' | 'host_patterns' | 'force_command' | 'source_address'

/** Which field of the host group form a server error code belongs to; other errors go to the top of the form. */
export function hostGroupErrorField(error: unknown): HostGroupField | null {
  if (!(error instanceof RpcError)) return null
  switch (error.code) {
    case 'slug_taken':
    case 'invalid_slug':
      return 'slug'
    case 'invalid_host_pattern':
      return 'host_patterns'
    case 'invalid_force_command':
      return 'force_command'
    case 'invalid_source_address':
      return 'source_address'
    default:
      return null
  }
}

/** `SHA256:Qk7v…x2Fo`: enough to compare with ssh-keygen -l. */
export function shortFingerprint(fingerprint: string) {
  const [prefix, hash = ''] = fingerprint.split(':')
  return hash.length > 12 ? `${prefix}:${hash.slice(0, 4)}…${hash.slice(-4)}` : fingerprint
}
