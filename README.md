<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/certifly-icon-light.svg">
    <img src="brand/certifly-icon-dark.svg" alt="certifly" width="96" height="96">
  </picture>
</p>

<h1 align="center">certifly</h1>

<p align="center">
  Your own private certificate authority, for easily maintaining all of your certificates.
</p>

<p align="center">
  <a href="#status">Status</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#getting-started">Getting started</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#license">License</a>
</p>

---

Most teams that run internal TLS end up with the same setup: a root key on someone's laptop or in
a safe, a few `openssl` one-liners in a wiki, and an unpleasant surprise every time a certificate
quietly expires. mTLS makes it worse, because now every client needs a certificate as well.

**certifly** is a small, self-hosted web app for running that private CA properly. Start a fresh
hierarchy with a root created in certifly, or keep the root you already have offline and let
certifly run the intermediates below it. Either way, it hands out webserver, mTLS server and mTLS
client certificates. You can issue them from the UI or the API, and certbot, Caddy, Traefik or
cert-manager can request them on their own over ACME. It keeps track of what it issued and tells
you before anything expires.

It is deliberately small. There is one instance and one team, with no organisations, projects or
billing.

## Why we built it

Making a certificate is the easy part. The hard part is everything after: knowing which
certificates exist, who has them, where they're deployed and when each one runs out. It means
renewing them before that happens and revoking the one on the laptop that just went missing,
then making sure every server actually notices. Six months later someone asks "who issued this,
and is it still valid?", and the answer is usually buried in somebody's shell history.

That bookkeeping is what a tool is good at. certifly records every certificate it issues, warns
you before it expires, revokes it in one click, publishes the CRL that servers check, and writes
down who did what. It also enforces the fiddly rules (name constraints, path lengths, key usages)
every time, so nobody has to remember them.

There are tools for this, but the good ones keep moving toward the enterprise. Infisical is a
good example: it has a capable certificate manager, but the parts a small team actually needs
sit behind enterprise licenses and paid plans. That includes ACME, EST, OCSP and importing an
intermediate signed by your own root. Other options are either full-blown platforms that take a
team to operate, or a CLI with no overview of what was issued.

certifly is the tool we wanted for ourselves: the essential PKI workflow in one small app you can
run yourself, with nothing held back behind a paywall.

## Status

**Pre-release.** Everything below is built and tested: the CA hierarchy, templates, issuance,
revocation, ACME, EST, trust bundles, alerts and SSH access through a gateway with our command-line tool.

## What it does

```
   root CA            ◀── created in certifly, or your existing offline root
          │
          ▼
   L2 intermediate    ◀── signed in certifly, or via CSR by the external root
          │
          ▼
   L3 issuing CAs     ◀── signed inside certifly by the L2
          │
          ├── webserver TLS certificates
          ├── mTLS server certificates
          └── mTLS client certificates
```

The depth is up to you: a root with one issuing CA works just as well.

- **Set up in the browser.** One command installs it. A short wizard and a checklist then lead from
  your account to email, single sign-on and a first CA with ready-made templates.
- **Your CA hierarchy, your way.** Create a root in certifly, or bring your own: certifly makes the
  key and CSR, you sign it wherever your root lives and upload the result. Below that, CAs sign
  each other inside certifly. Name constraints can limit a CA to your domains, so even a
  stolen key cannot sign for other names.
- **Templates.** Rules for what a certificate may contain: which domains and IP ranges, key types,
  maximum lifetime and key usages. Every certificate, however it was requested, goes through one.
- **Issuance.** Paste a CSR, or let certifly generate the key and download it once as PEM or
  PKCS#12. certifly never stores leaf keys.
- **Revocation.** Revoke with a reason. certifly publishes CRLs and the CA certificates at stable
  URLs that are embedded in every certificate it issues.
- **Automation.** ACME (with external account binding) for webservers and EST for devices and
  mTLS clients, plus a plain REST API with API keys.
- **Inventory and alerts.** Import certificates issued elsewhere to track their expiry too. Get
  an email or a webhook before anything runs out.
- **Trust bundles.** Named sets of CA certificates that clients can download to build their
  trust stores.
- **Audit log.** Who issued, revoked or changed what, and when.
- **SSH access.** People reach your servers through the certifly SSH gateway, on your jump host or
  next to certifly. Groups decide who may log in where and as whom, each connection is approved in
  the browser, and sessions can be recorded and watched. Hosts only trust the gateway's CA key, so
  no personal keys end up on them.

### The command-line tool

```sh
brew install onesrvnet/tap/certifly   # or see "Installing the CLI" below
certifly login --server certifly.example.com
certifly                              # pick a host and connect
certifly ssh web1 -- uptime           # or without the interface
```

The interface finds hosts as you type, keeps favourites and recent hosts on top, and takes the mouse
too. It connects through the SSH gateway with your registered YubiKey, or else with a registered key from
`~/.ssh`, and opens the approval in your browser. Colours, animations and the mouse are in its settings.

### Adding a host

In certifly, open SSH, Hosts and choose "Add host". It gives you one command to run on the server:

```sh
curl -fsSL https://certifly.example.com/api/pki/ssh/join.sh | sudo sh -s -- <join token>
```

The script stores the CA key, adds one `TrustedUserCAKeys` setting to sshd, has sshd check it and
registers the host. If a step fails, it puts everything back. Nothing of certifly keeps running on
the host.

The SSH logins a host already had still work. Leave at least one admin key in its
`authorized_keys`: if the gateway or certifly is down, you need that key to log in.

### Security keys

Host groups that require a YubiKey need an OpenSSH with FIDO support on the person's machine.
Apple's built-in `ssh` has none; `brew install openssh` provides it.

### On keys

CA private keys are encrypted at rest with a master key that lives outside the database. A stolen
database dump is useless on its own, and so is a database backup without that key. Back up
`CERTIFLY_MASTER_KEY` somewhere safe and offline. There is deliberately no button that exports a
CA key, not even for admins.

## Getting started

You need [Bun](https://bun.sh), Node 24 and Docker.

```sh
git clone https://github.com/onesrvnet/certifly.git
cd certifly
cp .env.sample .env                              # set SECRET_KEY: openssl rand -hex 32
docker compose -f docker/compose.dev.yml up -d   # Postgres, plus Mailpit for email
bun install
bun run dev
```

Open http://localhost:3000 and sign in with your email address. In development, the sign-in code
lands in Mailpit at http://localhost:8025. **The first person to sign in becomes the admin.**
Everyone after that needs an invite, or comes in through your OIDC provider if you allow that.

### Running it for real

You need a Linux server and a domain name that points at it. Run on the server:

```sh
curl -fsSL https://raw.githubusercontent.com/onesrvnet/certifly/main/install.sh | sh
```

The script installs Docker if you want, asks for the domain and starts certifly in `/opt/certifly`,
with a Let's Encrypt certificate or behind your own proxy. At the end it shows two things:

1. **The master key. Save it offline.** Without it, all your CAs are lost, and a backup of the
   database is useless.
2. **The setup link.** Open it to create your account. certifly then takes you through email and
   your first CA.

**Updating:** run the same command again. It saves the database in `/opt/certifly/backups` first,
where the last five backups stay, and keeps your settings. It leaves `compose.yml` alone too, so your own changes stay.

**Backups:** keep copies of the database, of the `certifly-data` volume (recordings of SSH sessions)
and, somewhere else, of the master key.

**Your own proxy** (Traefik, nginx, …) must forward to `127.0.0.1:3000`, set `X-Forwarded-For` and be the
only proxy in front of certifly: the last address in that header counts as the client's.

<details>
<summary>Installing by hand</summary>

Releases are published as `ghcr.io/onesrvnet/certifly` for amd64 and arm64.

```sh
mkdir -p certifly/docker && cd certifly
base=https://raw.githubusercontent.com/onesrvnet/certifly/main
for file in compose.yml compose.caddy.yml docker/Caddyfile; do curl -fsSL -o $file $base/$file; done
curl -fsSL -o .env $base/.env.sample && chmod 600 .env
```

Fill in `.env`, generating each secret fresh:

| Variable | Value |
|---|---|
| `URL` | `https://certifly.example.com` |
| `SECRET_KEY` | `openssl rand -hex 32` |
| `CERTIFLY_MASTER_KEY` | `openssl rand -hex 32`, different from `SECRET_KEY`. Keep a copy offline. |
| `POSTGRES_PASSWORD` | `openssl rand -hex 24` |
| `SETUP_TOKEN` | `openssl rand -hex 16`. Only the person holding it can become the first admin. |
| `TRUST_PROXY` | `true` |

With Caddy, which gets the Let's Encrypt certificate (ports 80 and 443 must be reachable from the
internet), also add these two lines:

```sh
CERTIFLY_DOMAIN=certifly.example.com
COMPOSE_FILE=compose.yml:compose.caddy.yml
```

Then run `docker compose up -d` and open `https://certifly.example.com/setup?token=<SETUP_TOKEN>`.
Database migrations run whenever the container starts, so updating is
`docker compose pull && docker compose up -d`.

</details>

### Installing the CLI

macOS: `brew install onesrvnet/tap/certifly`, updated with `brew upgrade certifly`.

Linux (and macOS without Homebrew):

```sh
curl -fsSL https://raw.githubusercontent.com/onesrvnet/certifly/main/cli/install.sh | sh
```

It installs the latest release to `/usr/local/bin` (with sudo if needed) after checking its
SHA-256 checksum. Set `INSTALL_DIR` for another folder or `CERTIFLY_VERSION` for a specific
release. `certifly update` installs newer releases later; the TUI shows when one is out.

### SSH gateway

The gateway takes people's SSH connections, lets them approve each one in the browser, records the
session and connects them to the host. It is one program, `certifly-gateway`, and can run on a
different server than certifly, such as your jump host. It needs to reach certifly over HTTPS and your
hosts over SSH; certifly never connects to it.

Add the gateway in certifly under SSH, Gateways. It gives you one command to run on the gateway's server,
which needs Linux with systemd:

```sh
curl -fsSL https://certifly.example.com/api/pki/ssh/gateway.sh | sudo sh -s -- <setup token>
```

Without curl, start it with `wget -qO- https://…` instead. The script downloads the latest `certifly-gateway`
from the GitHub release, checks its checksum and installs it in `/opt/certifly-gateway` as a service. To update it, run the command
again with a new setup token.

It listens on port 2222 (add `--listen :<port>` for another), so the server's own SSH access stays as it is. Its keys are in
`/var/lib/certifly-gateway`. The image `ghcr.io/onesrvnet/certifly-gateway` does the same with
`CERTIFLY_SERVER` and `CERTIFLY_SETUP_TOKEN` set and a volume at that path.

People connect with `ssh -p 2222 <login>+<host>@ssh.example.com`, or without a host to pick one from a
list. `scp`, `sftp` and, where the host group allows it, `ssh -L` work the same way. Certificates and
keys for hosts never reach their computers. If the gateway or certifly is down, nobody gets in this way: keep a separate
emergency login on each host.

A recording holds what the terminal showed, not what was typed. Of file transfers and forwarded ports it
holds names, sizes and destinations, not contents. Commands without a terminal are recorded up to 16 MB.

Recordings of SSH sessions are encrypted files in `/data/recordings` (`RECORDINGS_DIR`), which
`compose.yml` puts on a volume. Back it up along with the database.

certifly runs as user 1000 and has to be able to write there. With a directory of the host mounted at `/data`,
run `chown -R 1000:1000 <directory>` on the host first. Otherwise recorded sessions are refused with "The
session could not be recorded", and certifly logs `EACCES`.

## Configuration

Everything is configured through environment variables. [.env.sample](.env.sample) explains each
one. The important ones are:

| Variable | What it is for |
|---|---|
| `URL` | Public address of the instance |
| `SECRET_KEY` | Signs sessions and encrypts small secrets. `openssl rand -hex 32` |
| `CERTIFLY_MASTER_KEY` | Encrypts CA private keys. Must differ from `SECRET_KEY`. **Back it up offline.** |
| `DATABASE_URL` | PostgreSQL connection string |
| `RECORDINGS_DIR` | Directory for the encrypted recordings of SSH sessions |
| `SETUP_TOKEN` | One-time token the first sign-in must present |
| `SMTP_URL`, `SMTP_FROM` | Outgoing email for sign-in codes, invites and alerts. Wins over Settings, Email |
| `OIDC_*` | Optional single sign-on. Easier under Settings, Single sign-on; these win when set, and let everyone from the provider join as viewer |
| `PKI_BASE_URL` | Base for the CRL and CA certificate URLs written into certificates. Defaults to `URL` |
| `SERVICES` | Which roles this process runs: `web`, `worker`, `cron` |
| `OIDC_GROUPS_CLAIM` | ID token claim whose values map onto certifly groups at sign-in |
| `OIDC_TRUST_EMAIL` | Accept email addresses the provider does not confirm, for example with Microsoft Entra |
| `EST_PROXY_SECRET` | Shared secret the TLS proxy sends, so EST re-enrollment can trust its client-certificate header |
| `ACME_HTTP01_PORT`, `ACME_TLSALPN01_PORT` | Ports for ACME challenge checks (80 and 443) |

## Development

| Command | What it does |
|---|---|
| `bun run dev` | Start the app with hot reload |
| `bun run typecheck` | Type-check every workspace |
| `bun run test:unit` | Unit tests; no services needed |
| `bun run test:api` | API tests against the dev stack |
| `bun run db:generate` | Generate a migration after changing the schema |
| `cd cli && go test ./...` | Tests of the command-line tool |

certifly is a [Nuxt](https://nuxt.com) app at the repository root, on top of framework-free Bun workspace
packages in `packages/`. Domain logic and permissions live in `packages/core` and the database
schema in `packages/db`.

## License

certifly is **source-available** under the [Business Source License 1.1](LICENSE). You may read,
change and run it, including in production for your own company. You may not offer it to others
as a hosted or managed service. Each version becomes Apache-2.0 four years after its release.

Need different terms? Get in touch with [onesrv](https://onesrv.net).
