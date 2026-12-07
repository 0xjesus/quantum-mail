# quantum-mail

A small, self-hosted mail server written in Rust for people who run a handful of domains and want one static binary,
an HTTP API and a native [MCP](https://modelcontextprotocol.io) server so that agents can read and send mail with
scoped tokens.

It receives mail over SMTP, lets users submit mail on port 465, serves mailboxes over IMAP, and sends outbound mail
either directly or through SMTP relays with per-domain routes, DKIM signing and daily or monthly quotas.

## Why

General-purpose mail servers do a lot and ask a lot: several daemons, a database, a web admin and hundreds of
settings. quantum-mail aims at the small case: a few domains and a few mailboxes on a small VPS, with everything in one
process, little memory, and an API designed for automation. It was written from the RFCs; no code from other mail
servers was used.

## Features

- **SMTP inbound (port 25):** STARTTLS, PIPELINING, 8BITMIME, SMTPUTF8, CHUNKING, ENHANCEDSTATUSCODES, size limits,
  per-IP connection and message rate limits. SPF, DKIM, DMARC and ARC verification with an `Authentication-Results`
  header.
- **Submission (port 465, implicit TLS, RFC 8314):** AUTH PLAIN/LOGIN, sender checks against the account and its
  aliases.
- **IMAP (port 993):** IMAP4rev1 with IDLE, UIDPLUS, MOVE, SPECIAL-USE, NAMESPACE, LITERAL+, SASL-IR, ENABLE, ESEARCH,
  LIST-EXTENDED. Full-text SEARCH backed by an SQLite FTS5 trigram index.
- **Outbound queue:** direct delivery or relays, routes per sender domain, DKIM (ed25519 and RSA), retries with
  backoff, a delivery log, per-relay daily and monthly quotas that hold mail in the queue instead of bouncing it, and
  alert mails when a relay fails, a message is stuck, the certificate is about to expire or the disk fills up.
- **Accounts:** domains and domain aliases, address aliases, plus-addressing, per-mailbox forwarding with an optional
  local copy, quotas. Password hashes in argon2id; imported bcrypt, scrypt, PBKDF2, SHA-crypt, MD5-crypt and LDAP
  `{SSHA*}` hashes are accepted and upgraded on first login.
- **HTTP API and MCP:** 22 MCP tools (search, read, threads, drafts, send, move, flags, aliases, delivery status…)
  behind bearer tokens with scopes such as `read`, `draft`, `organize`, `send` or `send_confirm`. See
  [docs/API.md](docs/API.md).
- **Operations:** encrypted backups and restore with integrity checks, `doctor` to audit the DNS of every domain (MX,
  SPF, DKIM, DMARC, SRV), Prometheus metrics, TLS certificates reloaded on change, systemd units with memory limits.
- **Migration:** `quantum-mail migrate` imports configuration and mirrors mailboxes over IMAP from the previous server,
  verifies parity (count, SHA-256, flags and dates) and can copy back what arrived after the switch. See
  [docs/MIGRACION.md](docs/MIGRACION.md).

Storage is an append-only journal (the source of truth) plus SQLite indexes that can be rebuilt from it.

## Status

Young but in production for a few low-volume domains. Measured on 2 vCPUs: a 17 MB static binary, about 25 MB of RSS
when idle and under 110 MB under load, start-up in about 100 ms, 50 incoming messages per second with none lost,
SELECT over 50,000 messages in 45 ms and search p95 in 22 ms. A `kill -9` test runs 100 crash cycles without losing
or duplicating mail.

Not implemented: Sieve, JMAP, CalDAV/CardDAV, POP3, a webmail.

## Build

Requires Rust (the version is pinned in `rust-toolchain.toml`) on Linux.

```sh
cargo build --release -p quantum-mail
cargo test --workspace
just build-musl     # static musl binary built in an Alpine container (Docker)
just check          # fmt, clippy, tests, cargo deny and the license policy self-test
```

Interoperability suites run against Postfix, Dovecot, Mailpit, swaks, imaptest, imapsync, mbsync and testssl.sh in
Docker (`just test-interop-smtp`, `just test-interop-imap`), and the full migration and switch-over is rehearsed in
containers with `scripts/ensayo-corte.sh`.

## Run

```sh
quantum-mail admin --data data domain add example.com
quantum-mail admin --data data account add ana@example.com --password-stdin
quantum-mail admin --data data key init /etc/quantum-mail/master.key   # 0600, outside data/ and backups
export QM_MASTER_KEY=/etc/quantum-mail/master.key
quantum-mail admin --data data dkim generate example.com s1 --algorithm ed25519
quantum-mail admin --data data relay add relay --host smtp.relay.example --port 2465 --tls implicit \
  --user USER --password-stdin --daily-limit 100
quantum-mail admin --data data route set '*' relay
quantum-mail serve --config quantum-mail.toml
```

A complete configuration is in [deploy/quantum-mail.toml.ejemplo](deploy/quantum-mail.toml.ejemplo), and
`deploy/instalar.sh` installs the binary, the systemd units and the backup and DNS-check timers on a Debian or Ubuntu
server.

## Licence

MIT, see [LICENSE](LICENSE). Dependencies are restricted to permissive licences (MIT, Apache-2.0, BSD, ISC, Zlib,
Unicode); `cargo deny` rejects GPL, LGPL, AGPL and SSPL in CI.

## En español

quantum-mail es un servidor de correo autoalojado en Rust: un solo binario estático con SMTP, envío por 465, IMAP,
cola de salida con relevos y DKIM, y una API HTTP y un servidor MCP para que los agentes lean y envíen correo con
tokens de permisos limitados. Está pensado para pocos dominios en un servidor pequeño. La documentación de operación
(API, migración, ejemplos de configuración) está en español en `docs/` y `deploy/`.
