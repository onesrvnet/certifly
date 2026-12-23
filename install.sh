#!/bin/sh
# Installs certifly on a server with Docker Compose, or updates it:
#
#   curl -fsSL https://raw.githubusercontent.com/onesrvnet/certifly/main/install.sh | sh
#
# It asks for the domain and how HTTPS works, creates the secrets, starts certifly and prints the
# master key and the link to set it up. Run again, it offers an update and saves the database
# first; secrets and settings are never replaced.
#
# Without a terminal, answer through environment variables:
#   CERTIFLY_DOMAIN    e.g. certifly.example.com
#   CERTIFLY_HTTPS     letsencrypt or proxy
#   CERTIFLY_YES=1     yes to installing Docker and to updating
# Also:
#   CERTIFLY_DIR       where it goes, default /opt/certifly (macOS: ~/certifly)
#   CERTIFLY_VERSION   a version such as 0.2.1 instead of the latest release

set -eu

BASE="${CERTIFLY_BASE:-https://raw.githubusercontent.com/onesrvnet/certifly/main}"
DOCKER_DOCS="https://docs.docker.com/engine/install/"

fail() {
	echo "certifly install: $*" >&2
	exit 1
}
step() { printf '  ✓ %s\n' "$*"; }
note() { printf '  %s\n' "$*"; }

# On Linux, the folder and Docker belong to root.
as_root() {
	if [ "$os" = Linux ] && [ "$(id -u)" -ne 0 ]; then sudo "$@"; else "$@"; fi
}

# The script itself arrives on stdin, so answers come from the terminal.
ask() {
	{ : </dev/tty; } 2>/dev/null || fail "there is no terminal to ask \"$1\"; set $2 instead"
	printf '  %s ' "$1" >/dev/tty
	IFS= read -r answer </dev/tty || fail "no answer"
}

confirm() {
	[ "${CERTIFLY_YES:-}" = 1 ] && return 0
	ask "$1 (y/n)" CERTIFLY_YES=1
	case "$answer" in
	[yY] | [yY][eE][sS]) return 0 ;;
	*) return 1 ;;
	esac
}

secret() { od -An -v -N "$1" -tx1 /dev/urandom | tr -d ' \n'; }

fetch() { curl -fsSL -o "$2" "$1" || fail "could not download $1"; }

has_docker() { command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; }

ensure_docker() {
	if ! has_docker; then
		[ "$os" = Linux ] || fail "Docker is required. Install Docker Desktop, start it and run this again: https://docs.docker.com/desktop/"
		note "Docker with Compose is not installed."
		confirm "Install it now with the script from https://get.docker.com?" || fail "Docker is required, see $DOCKER_DOCS"
		fetch https://get.docker.com "$tmp/get-docker.sh"
		as_root sh "$tmp/get-docker.sh" || fail "Docker could not be installed, see $DOCKER_DOCS"
		has_docker || fail "Docker Compose is still missing, see $DOCKER_DOCS"
	fi
	as_root docker info >/dev/null 2>&1 || fail "Docker is installed but not running. Start it and run this again."
	step "Docker"
}

compose() { as_root docker compose "$@"; }

start() {
	compose up -d --wait --wait-timeout 300 && return
	compose logs --tail 20 certifly >&2 || true
	fail "certifly did not start; its last messages are above. Your master key is in $dir/.env."
}

update() {
	note "certifly is already installed in $dir."
	confirm "Update it now?" || {
		note "Nothing was changed."
		return
	}
	compose up -d --wait postgres || fail "the database does not start; nothing was updated"
	backup="$dir/backups/$(date +%Y-%m-%d-%H%M%S).dump"
	as_root mkdir -p -m 700 "$dir/backups"
	# The redirect has to happen as root too. A dump that stopped halfway must not look like a backup.
	# shellcheck disable=SC2016
	as_root sh -c 'umask 077; docker compose exec -T postgres pg_dump -U certifly -Fc certifly >"$1.part" && [ -s "$1.part" ] && mv "$1.part" "$1" || { rm -f "$1.part"; exit 1; }' sh "$backup" ||
		fail "the database could not be saved; nothing was updated"
	step "Database saved in $backup"
	compose pull || fail "the new version could not be downloaded; nothing was updated"
	start
	step "certifly is up to date"
	# Only files with the exact name this script gives them; the names sort by date.
	# shellcheck disable=SC2016
	as_root sh -c 'cd "$1" && ls | grep -E "^[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}\.dump$" | sort -r | tail -n +6 | while IFS= read -r old; do rm -f -- "$old"; done' sh "$dir/backups" ||
		note "Older backups in $dir/backups could not be deleted."
	note ""
	note "The backup does not hold the master key or recordings of SSH sessions."
}

install_new() {
	domain="${CERTIFLY_DOMAIN:-}"
	[ -n "$domain" ] || {
		ask "Domain, for example certifly.example.com:" CERTIFLY_DOMAIN
		domain="$answer"
	}
	domain="$(printf '%s' "$domain" | tr '[:upper:]' '[:lower:]' | sed -e 's#^https\{0,1\}://##' -e 's#/*$##' -e 's/^ *//' -e 's/ *$//')"
	# grep looks at each line on its own, so line breaks have to go first: this ends up in .env.
	case "$domain" in
	*[!a-z0-9.-]*) fail "\"$domain\" is not a domain name" ;;
	esac
	printf '%s' "$domain" | grep -Eq '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$' || fail "\"$domain\" is not a domain name"

	https="${CERTIFLY_HTTPS:-}"
	[ -n "$https" ] || {
		note "HTTPS:  1) Let's Encrypt, ports 80 and 443 must be reachable from the internet"
		note "        2) My own proxy"
		ask "Choose [1]:" CERTIFLY_HTTPS
		case "$answer" in
		"" | 1) https=letsencrypt ;;
		2) https=proxy ;;
		*) fail "choose 1 or 2" ;;
		esac
	}
	case "$https" in
	letsencrypt) files="compose.yml:compose.caddy.yml" ;;
	proxy) files="compose.yml" ;;
	*) fail "CERTIFLY_HTTPS is letsencrypt or proxy" ;;
	esac

	as_root mkdir -p "$dir/docker" || fail "could not create $dir"
	for file in compose.yml compose.caddy.yml docker/Caddyfile; do
		fetch "$BASE/$file" "$tmp/file"
		as_root install -m 644 "$tmp/file" "$dir/$file"
	done
	cd "$dir"

	master_key="$(secret 32)"
	setup_token="$(secret 16)"
	[ "${#master_key}" -eq 64 ] && [ "${#setup_token}" -eq 32 ] || fail "could not create secrets"
	# Created empty and private first, so the secrets are never readable by others. It gets its name
	# last: a run that stopped before leaves no .env, and the next one starts over.
	as_root install -m 600 /dev/null .env.new
	as_root tee .env.new >/dev/null <<-ENV
		# Created by install.sh. Every setting: https://github.com/onesrvnet/certifly/blob/main/.env.sample
		URL=https://$domain
		CERTIFLY_DOMAIN=$domain
		COMPOSE_FILE=$files
		TRUST_PROXY=true
		SECRET_KEY=$(secret 32)
		# Encrypts all CA keys. Keep a copy offline: without it, a database backup is useless.
		CERTIFLY_MASTER_KEY=$master_key
		POSTGRES_PASSWORD=$(secret 24)
		SETUP_TOKEN=$setup_token
		${CERTIFLY_VERSION:+CERTIFLY_VERSION=$CERTIFLY_VERSION}
	ENV
	as_root mv .env.new .env
	step "Secrets created in $dir/.env"

	compose pull || {
		# Nothing uses these secrets yet, so the next run may start over.
		as_root rm -f .env
		fail "certifly could not be downloaded"
	}
	start
	step "certifly is running"

	cat <<-TEXT

		  MASTER KEY: save it offline now, for example in a password manager

		    $master_key

		  It encrypts the keys of all your CAs. Without it they are lost, and
		  database backups do not contain it.

	TEXT
	if [ "$https" = proxy ]; then
		note "Point your proxy for $domain at http://127.0.0.1:3000."
	else
		tries=0
		until curl -fsS -o /dev/null --max-time 5 "https://$domain/_health" 2>/dev/null; do
			tries=$((tries + 1))
			[ "$tries" -lt "${CERTIFLY_TRIES:-12}" ] || {
				note "https://$domain does not answer yet. Check that the domain points to this"
				note "server and that ports 80 and 443 are open. Caddy keeps trying."
				break
			}
			sleep 5
		done
	fi
	cat <<-TEXT

		  Continue here:
		  https://$domain/setup?token=$setup_token

	TEXT
}

# Everything runs from main, so a download cut off halfway runs nothing.
main() {
	os="$(uname -s)"
	case "$os" in
	Linux) dir="${CERTIFLY_DIR:-/opt/certifly}" ;;
	Darwin) dir="${CERTIFLY_DIR:-$HOME/certifly}" ;;
	*) fail "unsupported system $os; certifly runs on Linux and macOS" ;;
	esac
	case "$dir" in
	/*) ;;
	*) fail "CERTIFLY_DIR must be an absolute path" ;;
	esac
	command -v curl >/dev/null 2>&1 || fail "curl is required"
	if [ "$os" = Linux ] && [ "$(id -u)" -ne 0 ]; then
		command -v sudo >/dev/null 2>&1 || fail "run this as root"
	fi
	# Settings of another project in this shell must not reach Compose.
	unset COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES COMPOSE_ENV_FILES
	tmp="$(mktemp -d)"
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 1' INT TERM

	printf '\n  certifly setup\n\n'
	ensure_docker
	if as_root test -e "$dir/.env"; then
		cd "$dir"
		update
	else
		install_new
	fi
}

main "$@"
