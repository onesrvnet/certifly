/** Where a host keeps the public keys it accepts the gateway's certificates from. */
export const SSH_CA_FILE = '/etc/ssh/certifly_ca.pub'

/**
 * The shell script that sets a host up for the gateway: `curl … | sh -s -- <token>`, as root.
 *
 * It writes the CA keys and one sshd setting, has sshd check them, registers the host and only
 * then reloads sshd. When any step before that fails, the old files come back and sshd never
 * noticed. Nothing of certifly keeps running on the host. POSIX sh, because small systems have
 * nothing else. `CERTIFLY_SSH_DIR` and `CERTIFLY_SSHD` point tests at another sshd.
 */
export function sshJoinScript(base_url: string): string {
  const server = base_url.replace(/\/$/, '')
  // Everything is in a function that the last line calls, so half a download does nothing.
  return SCRIPT.replace('@SERVER@', () => server.replace(/'/g, `'\\''`))
}

const SCRIPT = String.raw`#!/bin/sh
# Sets up this host for the certifly SSH gateway. Run it as root:
#   curl -fsSL <server>/api/pki/ssh/join.sh | sh -s -- <join token> [--name NAME]... [--address ADDRESS]
#
# --name     a name people use for this host (default: its full host name); repeat it for more
# --address  where the gateway connects to, when that is not the first name

say() { printf '%s\n' "$*"; }
die() { printf 'certifly: %s\n' "$*" >&2; exit 1; }

keep() { if [ -e "$1" ]; then cp -p "$1" "$tmp/$2"; fi; }
put_back() { if [ -e "$tmp/$2" ]; then cp -p "$tmp/$2" "$1"; else rm -f "$1"; fi; }

finish() {
  status=$?
  trap - EXIT
  if [ "$changed" = yes ]; then
    put_back "$ca" ca
    put_back "$dropin" dropin
    put_back "$config" config
    say 'certifly: nothing was changed on this host.' >&2
  fi
  rm -rf "$tmp"
  exit "$status"
}

# What sshd makes of its configuration, as "keyword value" lines.
effective() {
  "$sshd" -T -f "$config" 2>/dev/null || "$sshd" -T -f "$config" -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null
}
setting() { effective | awk -v k="$1" 'tolower($1) == k { print $2; exit }'; }

quoted() { awk 'BEGIN { printf "[" } { printf "%s\"%s\"", (NR > 1 ? "," : ""), $0 } END { printf "]" }'; }

reload() {
  if command -v systemctl >/dev/null 2>&1; then
    for unit in ssh sshd; do
      if systemctl is-active --quiet "$unit"; then systemctl reload "$unit"; return; fi
    done
    # With socket activation sshd starts for each connection and reads its settings then.
    for unit in ssh.socket sshd.socket; do
      if systemctl is-active --quiet "$unit"; then return 0; fi
    done
  fi
  if [ -r /var/run/sshd.pid ]; then kill -HUP "$(cat /var/run/sshd.pid)"; return; fi
  [ "$(uname)" = Darwin ]
}

main() {
  set -eu
  server='@SERVER@'
  dir=$(printf '%s' "$CERTIFLY_SSH_DIR")
  config="$dir/sshd_config"
  ca="$dir/certifly_ca.pub"
  dropin="$dir/sshd_config.d/50-certifly.conf"
  changed=no

  token=''
  names=''
  address=''
  while [ $# -gt 0 ]; do
    case "$1" in
      --name) [ $# -gt 1 ] || die '--name needs a value'; names="$names $2"; shift 2 ;;
      --address) [ $# -gt 1 ] || die '--address needs a value'; address=$2; shift 2 ;;
      cfj_*) token=$1; shift ;;
      *) die "unknown argument: $1" ;;
    esac
  done
  case "$token" in
    '') die 'give the join token from certifly' ;;
    *[!A-Za-z0-9_-]*) die 'the join token is not valid' ;;
  esac
  [ "$dir" != /etc/ssh ] || [ "$(id -u)" = 0 ] || die 'run this as root'
  command -v curl >/dev/null 2>&1 || die 'curl is missing'

  sshd=$CERTIFLY_SSHD
  if [ -z "$sshd" ]; then
    for sshd in /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd ''; do [ ! -x "$sshd" ] || break; done
  fi
  [ -n "$sshd" ] || die 'sshd is not installed'
  [ -r "$config" ] || die "$config does not exist"

  [ -n "$names" ] || names=$(hostname -f 2>/dev/null || hostname)
  names=$(printf '%s' "$names" | tr 'A-Z ' 'a-z\n' | sed '/^$/d')
  for name in $names $address; do
    case "$name" in *[!A-Za-z0-9.:_-]*) die "not a host name: $name" ;; esac
  done

  tmp=$(mktemp -d)
  trap finish EXIT
  trap 'exit 1' HUP INT TERM
  umask 022

  "$sshd" -t -f "$config" || die 'sshd already refuses its configuration; fix that first'

  curl -fsS "$server/api/pki/ssh/ca.pub" -o "$tmp/keys" || die "could not get the CA keys from $server"
  grep -q '^\(ssh\|ecdsa\)-' "$tmp/keys" || die "$server did not answer with CA keys"

  keep "$ca" ca
  keep "$dropin" dropin
  keep "$config" config
  changed=yes
  cat "$tmp/keys" > "$ca"
  chmod 644 "$ca"
  mkdir -p "$dir/sshd_config.d"
  {
    say "# The certifly SSH gateway logs in with certificates from these keys."
    say "TrustedUserCAKeys $ca"
  } > "$dropin"
  chmod 644 "$dropin"
  if command -v restorecon >/dev/null 2>&1; then restorecon "$ca" "$dropin" || true; fi

  "$sshd" -t -f "$config" || die 'sshd refuses the new configuration'
  now=$(setting trustedusercakeys)
  if [ -z "$now" ] || [ "$now" = none ]; then
    # This sshd_config does not read sshd_config.d, so the line goes to its top.
    { say "TrustedUserCAKeys $ca"; cat "$tmp/config"; } > "$config"
    "$sshd" -t -f "$config" || die 'sshd refuses the new configuration'
    now=$(setting trustedusercakeys)
  fi
  [ "$now" = "$ca" ] || die "sshd already trusts the CA keys in $now. Add the keys from $server/api/pki/ssh/ca.pub to that file and add the host by hand."
  [ "$(setting pubkeyauthentication)" != no ] || die 'sshd has PubkeyAuthentication off; the gateway needs it'
  for key in authorizedprincipalsfile authorizedprincipalscommand; do
    value=$(setting "$key")
    [ -z "$value" ] || [ "$value" = none ] || die "sshd has $key set to $value, which decides about certificates; remove it first"
  done
  say 'sshd accepts the settings'

  effective | awk 'tolower($1) == "hostkey" { print $2 }' | while read -r file; do
    if [ -r "$file.pub" ]; then cat "$file.pub"; elif [ -r "$file" ]; then ssh-keygen -y -f "$file"; fi
  done | awk '$1 != "ssh-dss" && NF > 1 { print $1 " " $2 }' > "$tmp/hostkeys"
  [ -s "$tmp/hostkeys" ] || die 'this sshd has no host keys'

  # Accounts of the system itself: nobody gets one of them as their own username.
  first=$(awk 'tolower($1) == "uid_min" { print $2; exit }' /etc/login.defs 2>/dev/null || true)
  accounts=$(awk -F: -v first="$first" 'BEGIN { if (first == "") first = 1000 } !/^#/ && $3 != "" && $3 < first { print $1 }' /etc/passwd | grep '^[A-Za-z0-9_][A-Za-z0-9_.-]*$' || true)

  {
    printf '{"token":"%s","hostnames":%s,"public_keys":%s' "$token" "$(printf '%s\n' "$names" | quoted)" "$(quoted < "$tmp/hostkeys")"
    printf ',"port":%s' "$(setting port)"
    [ -z "$address" ] || printf ',"address":"%s"' "$address"
    [ -z "$accounts" ] || printf ',"system_accounts":%s' "$(printf '%s\n' "$accounts" | quoted)"
    printf '}'
  } > "$tmp/request"
  code=$(curl -sS -o "$tmp/answer" -w '%{http_code}' -H 'content-type: application/json' --data-binary "@$tmp/request" "$server/api/v2/ssh_hosts/join") || die "could not reach $server"
  if [ "$code" != 200 ]; then
    message=$(sed -n 's/.*"message":"\([^"]*\)".*/\1/p' "$tmp/answer")
    die "$server refused: $message (HTTP $code)"
  fi
  changed=no
  say "registered as $(printf '%s\n' "$names" | head -n 1)"

  if [ "$dir" = /etc/ssh ]; then
    if reload; then say 'sshd reloaded'; else say 'Reload sshd yourself now; until then it does not know the gateway.'; fi
  fi
  say 'Done. The SSH logins this host already had still work.'
  say 'Leave at least one admin key on it: if the gateway or certifly is down, you need that key to log in.'
}

CERTIFLY_SSH_DIR=$(printenv CERTIFLY_SSH_DIR || echo /etc/ssh)
CERTIFLY_SSHD=$(printenv CERTIFLY_SSHD || true)
main "$@"
`
