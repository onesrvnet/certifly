/**
 * The shell script that installs the SSH gateway on a server: `curl … | sudo sh -s -- <setup token>`.
 *
 * It downloads the latest release for the machine from GitHub, checks its SHA-256 checksum and lets
 * the program install itself as a service. Run again with a new token, it updates the program.
 * `CERTIFLY_RELEASES` and `CERTIFLY_BIN_DIR` point tests elsewhere.
 */
export function sshGatewayScript(base_url: string): string {
  const server = base_url.replace(/\/$/, '')
  // Everything is in a function that the last line calls, so half a download does nothing.
  return SCRIPT.replace('@SERVER@', () => server.replace(/'/g, `'\\''`))
}

const SCRIPT = String.raw`#!/bin/sh
# Installs the certifly SSH gateway on this server. Run it as root:
#   curl -fsSL <server>/api/pki/ssh/gateway.sh | sh -s -- <setup token> [--listen ADDRESS:PORT]
#
# --listen  where people connect to, default :2222

die() { printf 'certifly: %s\n' "$*" >&2; exit 1; }

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$2" "$1"; else wget -qO "$2" "$1"; fi
}

main() {
  set -eu
  server='@SERVER@'
  [ $# -gt 0 ] || die 'give the setup token from certifly'
  [ "$(uname -s)" = Linux ] || die 'the gateway runs on Linux'
  [ "$(id -u)" = 0 ] || die 'run this as root'
  command -v systemctl >/dev/null 2>&1 || die 'systemd is missing; use the image ghcr.io/onesrvnet/certifly-gateway instead'
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || die 'curl or wget is missing'
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "there is no gateway for $(uname -m)" ;;
  esac

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  # The list of checksums names the files of the latest release, and so its version.
  fetch "$releases/latest/download/checksums.txt" "$tmp/checksums" || die "could not reach $releases"
  line=$(grep -E "^[0-9a-f]{64}  certifly-gateway_[0-9A-Za-z.-]+_linux_$arch[.]tar[.]gz$" "$tmp/checksums" | head -n 1)
  [ -n "$line" ] || die "the latest release has no gateway for $arch"
  want=$(printf '%s' "$line" | cut -c 1-64)
  asset=$(printf '%s' "$line" | cut -c 67-)
  version=$(printf '%s' "$asset" | cut -d _ -f 2)

  printf 'Downloading certifly-gateway %s\n' "$version"
  fetch "$releases/download/v$version/$asset" "$tmp/archive" || die "could not download $asset"
  [ "$(sha256sum "$tmp/archive" | cut -d ' ' -f 1)" = "$want" ] || die "$asset does not match its checksum; nothing was installed"
  tar -xzf "$tmp/archive" -C "$tmp" certifly-gateway

  # Started from its final place, because many servers run nothing from /tmp. Moved there in one
  # step, because a gateway that is running cannot be overwritten.
  # Open to everyone whatever the umask: the service runs as a user of its own.
  install -d -m 755 "$bin"
  install -m 755 "$tmp/certifly-gateway" "$bin/certifly-gateway.new"
  mv -f "$bin/certifly-gateway.new" "$bin/certifly-gateway"
  "$bin/certifly-gateway" install --server "$server" "$@"
}

releases=$(printenv CERTIFLY_RELEASES || echo https://github.com/onesrvnet/certifly/releases)
bin=$(printenv CERTIFLY_BIN_DIR || echo /opt/certifly-gateway)
main "$@"
`
