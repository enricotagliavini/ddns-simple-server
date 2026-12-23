# Refactor Plan — `ddns-simple-server`

> Scope: rewrite of the existing daemon into a modern Python 3.12+ project (see §Tasks for the ordered checklist).

## 1. Goal

Replace the hand-written, non-versioned `ddns-simple-server` script with a maintained, modern Python package that:

- Runs on **Python 3.12+** and is licensed **GPLv3**.
- Ships a proper **`pyproject.toml`** (installable, console entry point, test extras) and is put under **git**.
- Talks to **BIND `named`** via `nsupdate` (TSIG) and can manage **A, AAAA and TXT** records.
- Authenticates clients with an **API key + HMAC-SHA256 signed request** (no cleartext passwords).
- Keeps the footprint tiny: **stdlib at runtime**, plus the optional `systemd-python` (only for `sd_notify`); `pytest` is the only optional dev dependency.
- Comes with a systemd unit, an example config, a signed client script, an API-key generator, a **README**, and an **`AGENTS.md`**.

## 2. What the current code does (baseline)

`ddns-simple-server` is a daemonizing HTTP server (`http.server`) that:

1. Reads `/etc/ddns-simple-server/ddns-simple-server.ini`.
2. `fork`s twice (daemonize), drops root to a configured `user`/`group`, writes a PID file.
3. Accepts `POST` with `username` + `password`.
4. Authenticates against a per-user sha-512 `crypt()` hash (`chash`).
5. If the client IP changed since last time, runs `nsupdate -k <keyfile>` to replace the zone's **A** record and a **TXT** record (TXT holds a "Last changed" timestamp).

Shipping files: the daemon, `ddns-simple-server.service` (`Type=forking`), `generate_hash.sh`, `update_dns_record.sh`, an example `.ini`.

### Known issues to fix in the refactor
| # | Issue | Fix |
|---|-------|-----|
| 1 | `NameError`: `No key file specified for user %s ... % (user, ...)` references an undefined `user` (should be `username`) | corrected + covered by a test |
| 2 | Cleartext HTTP + password in body | HMAC-signed requests + recommended TLS front-end |
| 3 | Password compare with `==` (non constant-time) | `hmac.compare_digest` everywhere |
| 4 | `del password` gives false security; secrets handled sloppily | clear secret handling policy, `0600` key files |
| 5 | Module-level mutable `nsupdate_cmd` list mutated per request | build a fresh command list per call |
| 6 | `sys.stdout = log_file` hack for logging | real `logging` module + `FileHandler` |
| 7 | IPv4 only | also manage AAAA |
| 8 | No rate limiting | optional in-memory limiter |
| 9 | No startup validation of user `key`/`api_key` or file existence | validate + fail fast |
| 10 | `Type=forking` + PID file dance | `Type=simple`, foreground-first, optional `--fork` |

## 3. Design decisions

Decisions marked **(user chosen)** reflect the answers given during planning; others are the author's recommendation.

- **Web layer: stdlib `http.server.ThreadingHTTPServer`** — zero runtime deps, small attack surface, trivial to debug and to run under systemd. `aiohttp`/`AnyIO` are available on Rocky Linux but are overkill for a low-volume DDNS endpoint. *(recommendation)*
- **Auth: API key + HMAC-SHA256 signatures** per user. *(user chosen)*
- **Records: A, AAAA, TXT**, chosen per user. *(user chosen)*
- **Config: keep INI** (familiar, matches the original), extended with new options. *(recommendation)*
- **Deployment: systemd-first** — run in the foreground, no fork/daemonize by default, no PID file. Optional `--fork` performs the classic double-fork daemonization for non-systemd hosts (only then does it write a PID file). *(user chosen)*
- **Runtime deps: none**; dev deps: `pytest`. *(recommendation)*
- **Dependency policy: "as simple as possible, but as complex as necessary"**. Third-party deps are allowed, but each must be justified by a concrete need that the stdlib cannot reasonably meet — adding a dep merely because it exists is a quality regression. A dep that is already ubiquitous (installed by default on most distros) lowers this bar. *(user chosen)*
- **`systemd-python`**: the **only** optional runtime dependency, and it clears the bar in §3: implementing `sd_notify` (`READY=1`) correctly means opening the `$NOTIFY_SOCKET` Unix socket, framing the readiness message, and handling partial writes — non-trivial, error-prone socket plumbing that adds no value to this service. It is ubiquitous (shipped by systemd's own distro packages) and is available only when the app runs under systemd. The import is guarded, so the service still runs fine on hosts without systemd / without the package (falls back to plain `Type=simple` behavior).
- **TLS: fully outsourced** — this project does not implement TLS; it is expected to run behind a specialized front proxy (httpd, nginx, caddy, …) that terminates TLS. *(user chosen)*

## 4. Repository layout

```
ddns-simple-server/
├── AGENTS.md                        # AI/agent-oriented project guide
├── pyproject.toml                   # hatchling, src layout, console entry point, pytest extra
├── README.md                        # install / config / client / systemd / security
├── LICENSE                          # GPLv3
├── .gitignore
├── plans/
│   └── refactor-plan.md             # this file
├── src/
│   └── ddns_simple_server/
│       ├── __init__.py
│       ├── __main__.py              # argparse + orchestration (entry: ddns-simple-server)
│       ├── config.py                # INI parsing + validation
│       ├── auth.py                  # API-key registry + HMAC verify + rate limit
│       ├── dns.py                   # nsupdate request building + execution
│       ├── server.py                # HTTP handler, routing, JSON responses
│       └── daemon.py                # logging setup, fork, pidfile, signals
├── tests/
│   ├── conftest.py
│   ├── test_config.py
│   ├── test_auth.py
│   ├── test_dns.py
│   └── test_server.py
├── etc/
│   └── ddns-simple-server/
│       ├── ddns-simple-server.ini   # example config
│       └── keys/                    # per-user BIND TSIG key files (0600)
├── systemd/
│   └── ddns-simple-server.service   # Type=simple unit
└── scripts/
    ├── generate_api_key.sh          # replaces generate_hash.sh
    └── update_dns_record.sh         # signed client (replaces old client)
```

Package name: **`ddns-simple-server`** (distribution) → import package **`ddns_simple_server`**.
Console command: **`ddns-simple-server`** (`ddns_simple_server.__main__:main`).

## 5. Config schema (INI, extended)

```ini
[DDNS-OPTIONS]
# network
listen = ::1                # bind address; default IPv6 loopback. '::' = dual-stack
                            # (IPv6 + IPv4, IPv6 preferred); '127.0.0.1' for hosts
                            # without IPv6. Exposing beyond loopback only behind a
                            # TLS front-end
port = 8080
# where to write logs
log_file = /var/log/ddns-simple-server.log
# default zone (per-user override allowed)
zone = ddns.example.com
# service account the systemd unit runs the service as (Unit file: User=/Group=)
user = ddns
group = ddns
# behaviour
ttl = 60                    # default record TTL (seconds)
signature_ttl = 300         # HMAC timestamp validity window (seconds, anti-replay)
rate_limit = 0              # max requests/IP/minute (0 = disabled)

# one section per user; the section name is the record name (FQDN = <name>.<zone>)
[dnsrecord]
key = /etc/ddns-simple-server/keys/ddns.key   # BIND TSIG key file for nsupdate
api_key = <secret>                      # or api_key_file = /path/to/apikey
records = A                             # space-separated: A, AAAA, TXT
zone = ddns.example.com                 # optional per-user zone override
ttl = 30                                # optional per-user TTL override
```

Notes:
- `api_key` may be inline (config file is `0600`, owned by the service user) or point to a file via `api_key_file`.
- `api_key` is stored in the **clear** because HMAC verification requires the real secret (there is no secure one-way alternative). Document `0600` ownership.
- The record FQDN is `{name}.{zone}` (matches the original semantics).

## 6. Authentication (API key + HMAC)

Client request body (URL-encoded): `username`, `ipv4`, `ipv6` (any omitted), `api_key`, `timestamp`, `signature`.

Signing (client side):
```
timestamp = int(time.time())
canonical = f"{timestamp}\nusername={username}\nipv4={ipv4 or ''}\nipv6={ipv6 or ''}"
signature = hmac.new(api_key.encode(), canonical, sha256).hexdigest()
```
`api_key` is the identifier (not signed); the parameters that affect the update are.

Verification (server side):
1. Look up the user by `api_key` (startup builds an `api_key -> user` registry).
2. Recompute HMAC over the received `timestamp`+params using the stored secret; compare with `hmac.compare_digest`.
3. Reject if `abs(now - timestamp) > signature_ttl` (anti-replay).
4. Enforce optional per-IP `rate_limit` in `auth.py`.

Response is JSON: `{"status": "ok", "message": "..."}`.

## 7. DNS update (`dns.py`)

- Build `nsupdate` input for the selected record types, e.g.:
  ```
  server 127.0.0.1
  zone <zone>
  update delete <name>.<zone>. A
  update add <name>.<zone>. <ttl> A <ipv4>
  update delete <name>.<zone>. AAAA
  update add <name>.<zone>. <ttl> AAAA <ipv6>
  update delete <name>.<zone>. TXT
  update add <name>.<zone>. <ttl> TXT "ddns-simple-server updated <iso> from <ip>"
  send
  ```
  Record names must be fully qualified (`<name>.<zone>.`): nsupdate does not append the zone
  to relative names in update commands, so a bare name is rejected by named with NOTZONE.
- Execute with `subprocess.run([... 'nsupdate', '-k', keyfile], input=..., timeout=...)`; `returncode == 0` = success.
- **Idempotency**: track last IP per `(username, record_type)`; skip records whose value is unchanged and only rewrite TXT when an address actually changes.
- Validate/normalize IPs (reject malformed input before calling nsupdate).

## 8. HTTP interface (`server.py`)

- `POST /update` — sign and send a DDNS update (see §6/§7).
- `GET /health` — liveness probe (`200 OK`), no auth.
- **Dual-stack listening**: an IPv4 `listen` address binds `AF_INET`; an IPv6 address (e.g.
  `::`) binds `AF_INET6` with `IPV6_V6ONLY=0`, so one socket serves IPv6 natively and
  accepts IPv4 clients via IPv4-mapped addresses. IPv6 is the primary family when the
  host has it; `listen` must be a literal IP (validated at config load).
- 404 for other routes; clear JSON error bodies.
- HTTP status codes: `200` ok / nothing-to-change, `400` bad request, `401` bad signature / unknown key, `429` rate limited, `500` nsupdate failure.

## 9. Daemonization & deployment (`daemon.py`)

- **Systemd-first**: the daemon runs in the **foreground**. No `--fork` ⇒ **no PID file**.
- **systemd unit type**: `Type=simple` by default; `Type=notify` is supported if useful. `sd_notify` (`READY=1`) is done via the **`systemd-python`** package (widely available on distros by default), so no hand-rolled socket handling is needed.
- Optional `--fork` performs the classic double-fork daemonization for non-systemd hosts; only in this mode does it write a PID file.
- The service runs as the account named by ``user``/``group`` in the config, set by the
  ``User=``, ``Group=`` directives of the systemd unit. It is **not** started as root and
  performs **no** in-process privilege drop. (On non-systemd hosts using ``--fork``, run
  the launcher as the service user directly.) Privileged ports therefore need
  ``AmbientCapabilities=CAP_NET_BIND_SERVICE`` on the unit rather than root.
- Signals: `SIGTERM`/`SIGINT` -> graceful shutdown; `logging` module drives all output.
- Logs go to the **console** (stderr, captured by the journal) when running in the
  foreground; only under `--fork` — where the daemon has no console — is a log file used.
- Ensure the log file's directory exists at startup (only reached under `--fork`); the PID
  dir is likewise only created under `--fork`.
- **TLS is intentionally out of scope** — terminate TLS at the front proxy and forward the cleartext request to this service (typically over `localhost`), so no certificate handling lives here.

## 10. Testing

- `pytest` (dev extra) — plain `assert`-based, runnable too via `python -m pytest`.
- `test_config.py`: parse/validate valid + invalid configs; fail-fast on missing key/api_key.
- `test_auth.py`: HMAC verify correct/incorrect key, tampered params, stale timestamp, `compare_digest` usage.
- `test_dns.py`: nsupdate request-string building for A / AAAA / TXT combinations and idempotency decisions (no subprocess).
- `test_server.py`: spin up `ThreadingHTTPServer` in a thread, drive it with `urllib` as a signed client, assert JSON/status; stub `dns.update` to avoid real nsupdate.
- Keep runtime deps at **zero**; `pytest` is the only optional dep.

## 11. Implementation phases

Execution mode: **phase by phase**, with **tests interleaved per phase** and the repo kept green after each. **The user reviews each phase before it is committed** (no auto-commit per phase).

- **[P0] Scaffolding** — `pyproject.toml` (hatchling, `src/` layout, console entry point `ddns-simple-server`, `pytest` dev extra, Python `>=3.12`), package skeleton. Verify with `pip install -e .`.
- **[P1] `config.py`** — INI parsing + validation against the extended schema (§5). *Tests:* `tests/test_config.py`.
- **[P2] `auth.py`** — per-user API-key registry, HMAC-SHA256 verify (`compare_digest`), anti-replay window, optional rate limit. *Tests:* `tests/test_auth.py`.
- **[P3] `dns.py`** — `nsupdate` request building for A/AAAA/TXT, idempotency (skip unchanged records), IP validation, `subprocess.run` execution. *Tests:* `tests/test_dns.py`.
- **[P4] `server.py`** — `ThreadingHTTPServer` + handler, `POST /update` + `GET /health`, JSON responses + status codes. *Tests:* `tests/test_server.py` (in-process server, signed client, `dns.update` stubbed).
- **[P5] `daemon.py` + `__main__.py`** — console/file logging, foreground run, optional `--fork`/pidfile, signals, guarded `sd_notify`, argparse wiring.
- **[P6] Deployable assets + docs** — `etc/` example config + `keys/` note, `systemd/` unit (`Type=simple`/`notify`), `scripts/` (`generate_api_key.sh`, signed `update_dns_record.sh`), `README.md`.
- **[P7] Final verification** — full `pytest`, end-to-end smoke test, mark the checklist below complete.

## 12. Deliverables checklist (ordered)

- [ ] `git init`, `.gitignore`, **GPLv3 `LICENSE`** (done).
- [x] **[P0]** `pyproject.toml` (hatchling, src layout, entry point, `pytest` dev extra, Python `>=3.12`).
- [x] **[P1]** `src/ddns_simple_server/config.py` (+ `tests/test_config.py`).
- [x] **[P2]** `src/ddns_simple_server/auth.py` (registry + HMAC + rate limit) (+ `tests/test_auth.py`).
- [x] **[P3]** `src/ddns_simple_server/dns.py` (nsupdate build + run) (+ `tests/test_dns.py`).
- [x] **[P4]** `src/ddns_simple_server/server.py` (handler + routing + JSON) (+ `tests/test_server.py`).
- [x] **[P5]** `src/ddns_simple_server/daemon.py` (logging, fork, pidfile, signals) + `__main__.py` (argparse).
- [x] **[P6]** `etc/ddns-simple-server/ddns-simple-server.ini` (example) + `keys/` note.
- [x] **[P6]** `systemd/ddns-simple-server.service` (`Type=simple`; optional `Type=notify` with `sd_notify` via `systemd-python`).
- [x] **[P6]** `scripts/generate_api_key.sh` (replaces `generate_hash.sh`).
- [x] **[P6]** `scripts/update_dns_record.sh` (signed client; replaces old client).
- [x] **[P6]** `README.md` (`AGENTS.md` already exists).
- [x] **[P7]** Run `pytest` and fix failures; report results.

## 13. Open questions / assumptions

- **TLS**: explicitly **out of scope** for this project — terminate TLS at a dedicated front proxy (httpd/nginx/caddy/…). This service speaks cleartext HTTP only. *(user chosen)*
- **systemd `Type=notify`**: implementing `sd_notify(READY=1)` (so systemd waits for readiness) via the **`systemd-python`** package, with a guarded import so the service still runs without it (plain `Type=simple` fallback). Choose `Type=simple` or `Type=notify` for the unit. *(user chosen)*
- **TXT content/format**: "ddns-simple-server updated <iso> from <ip>" — *(assumption, can be templated/configured)*.
- **`generate_hash.sh`**: replaced by `generate_api_key.sh`; the old hash generator is dropped (password auth is removed). Say the word if you want it preserved for reference.
- **Per-user `zone` override**: supported in the schema but not required — *(assumption, can simplify to global-only if preferred)*.
