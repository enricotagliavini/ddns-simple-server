# ddns-simple-server

A small **Dynamic DNS (DDNS)** daemon that updates **BIND `named`** records on behalf of
remote clients. A client reports its current public IP; the server authenticates the client
with an HMAC-signed request and, if the IP changed, runs `nsupdate` (TSIG) to replace the
zone's **A / AAAA / TXT** records.

- **Web layer**: stdlib [`http.server`](https://docs.python.org/3/library/http.server.html)
  (`ThreadingHTTPServer`) — zero runtime dependencies, easy to run under systemd.
- **Auth**: per-user **API key + HMAC-SHA256** signed requests (no cleartext passwords).
- **Records**: **A, AAAA, TXT**, chosen per user; updates are idempotent.
- **Config**: INI file (see [Configuration](#configuration)).
- **Deployment**: **systemd-first** — runs in the foreground; optional `--fork` for
  non-systemd hosts. No PID file unless `--fork`.
- **Runtime deps**: **none** (stdlib only). `systemd-python` is optional (guarded import,
  only for `sd_notify`); `pytest` is the only dev dependency.

---

## Requirements

- Python **3.12+**
- [`nsupdate`](https://bind9.com/manuals/b9v/refman.htm nsupdate.1) (BIND), reachable on
  `localhost` by default, with a per-user TSIG key
- `curl` (client script) and `openssl` (client signing); `head`/`od` as a fallback for key
  generation

---

## Installation

```bash
pip install .                 # or: pip install -e . for a development install
pip install -e ".[dev]"       # also install pytest
```

This installs the `ddns-simple-server` console command. Run it with `--help` to see the
options.

---

## Configuration

Configuration is an INI file (the example lives at
[`etc/ddns-simple-server/ddns-simple-server.ini`](etc/ddns-simple-server/ddns-simple-server.ini)):

```ini
[DDNS-OPTIONS]
# bind address (IPv4 or IPv6 literal): '::1' (default) is IPv6 loopback;
# '::' is dual-stack (IPv6 + IPv4); '127.0.0.1' is IPv4 loopback. Exposing
# beyond loopback only behind a TLS front-end.
listen = ::1
port = 8080
# only used with --fork (see below)
log_file = /var/log/ddns-simple-server.log
zone = ddns.example.com
# service account the systemd unit runs as (User=/Group=)
user = ddns
group = ddns
# default record TTL (seconds)
ttl = 60
# HMAC timestamp validity window (seconds, anti-replay)
signature_ttl = 300
# max requests/account/minute (0 = disabled)
rate_limit = 0

# one section per user; the section name is the record name (FQDN = <name>.<zone>)
[dnsrecord]
# BIND TSIG key file for nsupdate
key = /etc/ddns-simple-server/keys/dnsrecord.key
api_key_file = /etc/ddns-simple-server/keys/dnsrecord.apikey
# space-separated: A, AAAA, TXT (must include A and/or AAAA)
records = A
```

> **Note:** comments must be on their own line — Python's `configparser` does not strip
> inline comments, so `key = value # comment` would make the comment part of the value.

### Options

| Option | Meaning |
|--------|---------|
| `listen` | Bind address (IPv4 or IPv6 literal). Default `::1` = IPv6 loopback; `::` = dual-stack (serves IPv6 and IPv4, IPv6 preferred); `127.0.0.1` = IPv4 loopback. Exposing beyond loopback is only recommended behind a TLS front-end. |
| `port` | Bind port (1–65535). Privileged ports (<1024) need `AmbientCapabilities=CAP_NET_BIND_SERVICE` on the unit. |
| `log_file` | Log file path. **Only used with `--fork`**; under systemd logs go to the journal. |
| `zone` | Default zone. Users may override with a per-user `zone`. |
| `user` / `group` | Service account the systemd unit runs the service as (set `User=`/`Group=` in the unit). |
| `ttl` | Default record TTL (seconds). Per-user override allowed. |
| `signature_ttl` | HMAC timestamp validity window, seconds (anti-replay). |
| `rate_limit` | Max requests per account (user section) per minute (`0` = disabled). |

Each user section requires a `key` (TSIG key file) and exactly one of `api_key` (inline) or
`api_key_file`. `records` must include at least one of `A` / `AAAA`.

> **`api_key` is stored in the clear** because HMAC verification needs the real secret. Keep
> the config file at mode `0600`, owned by the service user. Prefer `api_key_file` so the
> secret lives in its own `0600` file.

---

## Setting up keys

Both live under `etc/ddns-simple-server/keys/` (see the note in that directory). Protect
everything there with mode `0600`.

1. **BIND TSIG key** — one per user, for `nsupdate`:

   ```bash
   nsupdate-generate -k etc/ddns-simple-server/keys/dnsrecord.key dnsrecord
   ```

2. **API key** — one per user, for request signing:

   ```bash
   ./scripts/generate_api_key.sh etc/ddns-simple-server/keys/dnsrecord.apikey
   ```

   Point the user's `api_key_file` (or `api_key`) at it.

---

## Running

### systemd (recommended)

1. Create the service user/group (here `ddns`):

   ```bash
   sudo groupadd --system ddns
   sudo useradd --system --gid ddns --no-create-home --home-dir /etc/ddns-simple-server ddns
   ```

2. Install the config and keys (mode `0600`), then the unit:

   ```bash
   sudo install -d -o ddns -g ddns -m 0755 /etc/ddns-simple-server
   sudo install -m 0600 etc/ddns-simple-server/ddns-simple-server.ini /etc/ddns-simple-server/
   sudo install -d -o ddns -g ddns -m 0700 etc/ddns-simple-server/keys   # copy keys in, 0600
   sudo install -m 0644 systemd/ddns-simple-server.service \
       /etc/systemd/system/ddns-simple-server.service

   sudo systemctl daemon-reload
   sudo systemctl enable --now ddns-simple-server
   ```

3. Check it:

   ```bash
   systemctl status ddns-simple-server
   journalctl -u ddns-simple-server -f        # logs (foreground output) go here
   ```

The unit uses `Type=simple` and logs to the console (captured by the journal). To use
`sd_notify(READY=1)` readiness instead, install the optional `systemd-python` package and
change `Type=simple` to `Type=notify` in the unit.

### Non-systemd hosts

Use `--fork` to daemonize (double-fork) and write a PID file:

```bash
sudo ddns-simple-server --config /etc/ddns-simple-server/ddns-simple-server.ini --fork
```

(On such hosts, run the launcher as the service user directly — the service performs no
privilege dropping.)

### Options

| Flag | Description |
|------|-------------|
| `-c`, `--config` | INI path (default `/etc/ddns-simple-server/ddns-simple-server.ini`). |
| `--fork` | Daemonize (double-fork) for non-systemd hosts; writes a PID file. |
| `--pidfile` | PID file path (default `/run/ddns-simple-server.pid`; only with `--fork`). |
| `--debug` | Log at DEBUG level instead of INFO. |
| `--version` | Print the version. |

---

## Client

`scripts/update_dns_record.sh` signs a request with the user's API key and POSTs it to the
server's `/update` endpoint. The signature covers `timestamp + username + ipv4 + ipv6`, so
tampering or replay (older than `signature_ttl`) is rejected.

```bash
./scripts/update_dns_record.sh \
    --url https://dns.example.com \
    --username dnsrecord \
    --api-key-file /etc/ddns-simple-server/keys/dnsrecord.apikey \
    --ipv4 203.0.113.7 \
    --ipv6 2001:db8::7
```

Response (JSON): `{"status": "ok", "message": "updated A", "records": ["A"]}` or
`{"status": "ok", "message": "no changes"}`.

For hosts that should track their own addresses (e.g. from cron), `scripts/update_dns_record_auto.sh`
detects the default-gateway interface and its primary global IPv6 address, then signs and POSTs it —
same scheme as above, no manual IP configuration:

```bash
./scripts/update_dns_record_auto.sh \
    --url https://dns.example.com \
    --username dnsrecord \
    --api-key-file /etc/ddns-simple-server/keys/dnsrecord.apikey
```

The script sends the special value `ipv4=auto`: a host's local IPv4 is typically a private (RFC 1918)
address behind NAT, unreachable from the internet, so instead **the server updates the A record from
the client's IPv4 address** — the address it actually sees for the client (e.g. the public IP of the
NAT gateway), taken from `X-Real-IP` / `X-Forwarded-For` when a reverse proxy sets them, else the TCP
peer. The signature covers the literal `auto`; the server substitutes the address only after
verification. Over a native IPv6 connection there is no IPv4 value, so the A record is left
unchanged. An absent or empty `ipv4` means "no IPv4 to report" and skips the A record.

The IPv6 address can be overridden with `--iface` / `--ipv6`. The script exits non-zero on HTTP or
connection errors.

### Schedule it with a systemd user timer

On the client machine, run the update hourly (and 5 minutes after boot) with the shipped user
units (`systemd/ddns-update.service` + `systemd/ddns-update.timer`):

```bash
# 1. Put the script where the unit expects it (or edit ExecStart in the unit).
mkdir -p ~/.local/bin
cp scripts/update_dns_record_auto.sh ~/.local/bin/

# 2. Install the units.
mkdir -p ~/.config/systemd/user
cp systemd/ddns-update.service systemd/ddns-update.timer ~/.config/systemd/user/

# 3. Connection settings (the unit reads them via EnvironmentFile).
mkdir -p ~/.config/ddns-simple-server
cat > ~/.config/ddns-simple-server/update.conf <<EOF
DDNS_URL=https://dns.example.com
DDNS_USERNAME=dnsrecord
DDNS_API_KEY_FILE=$HOME/.config/ddns-simple-server/keys/dnsrecord.apikey
EOF

# 4. Enable the timer.
systemctl --user daemon-reload
systemctl --user enable --now ddns-update.timer
```

User units only run while the user is logged in; to also run at boot without a login, enable
lingering: `sudo loginctl enable-linger $USER`. Inspect with
`systemctl --user list-timers ddns-update.timer` and logs with
`journalctl --user-unit ddns-update.service`.

---

## Security notes

- **No cleartext passwords** — clients authenticate with an API key + HMAC-SHA256 signature.
- **Anti-replay** — signatures include an epoch `timestamp` validated within `signature_ttl`.
- **Rate limiting** — optional per-account limiter (`rate_limit`, keyed by the user's record name).
- **Reverse-proxy client IP** — the server resolves the client IP from `X-Real-IP` /
  `X-Forwarded-For` when present (falling back to the TCP peer); this feeds `ipv4=auto` and the
  access logs. The headers are trusted unconditionally: clients are authenticated, an authenticated
  client could set `ipv4` explicitly anyway, and rate limiting is per-account, so a spoofed header
  gains nothing. Have your proxy set them — nginx: `proxy_set_header X-Real-IP $remote_addr;`,
  httpd: `RequestHeader set X-Forwarded-For "%{REMOTE_ADDR}e"`.
- **TLS is outsourced** — this service speaks cleartext HTTP. Terminate TLS at a front proxy
  (nginx, Caddy, httpd) that forwards to this service (typically over `localhost`). Bind to a
  loopback address — the default `::1` (IPv6); use `::` (dual-stack) if the front proxy or
  clients connect over IPv4, or `127.0.0.1` on hosts without IPv6 — unless a front proxy is
  in front.
- **Secrets** — config and key files are `0600`, owned by the service user. The API key is
  stored in the clear by necessity (HMAC needs the real secret).
- **Privileges** — under systemd the service runs as `User=`/`Group=` and drops no
  privileges itself.

---

## Development

```bash
pip install -e ".[dev]"
./run_tests.sh              # full test suite (sets PYTHONPATH=src; no install required)
```

Runtime dependencies stay at zero; `pytest` is the only optional (dev) dependency.

---

## License

GPLv3. See [`LICENSE`](LICENSE).
