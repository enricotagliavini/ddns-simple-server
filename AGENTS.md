# AGENTS.md

Instructional context for AI agents working in this repository. Read this first, then
`plans/refactor-plan.md` — the plan is the source of truth for the target architecture.

## Project

`ddns-simple-server` is a small **Dynamic DNS (DDNS) daemon** that updates **BIND `named`**
records on behalf of remote clients. A client reports its current public IP; the server
authenticates the client and, if the IP changed, runs `nsupdate` (TSIG) to replace the zone's
A/TXT records.

- **Domain**: network/DNS infrastructure, self-hosted, low request volume.
- **License**: **GPLv3** (`LICENSE`).
- **Runtime**: Python **3.12+**, **stdlib at runtime**; the only optional dep is `systemd-python`
  (for `sd_notify`), and `pytest` is the only optional dev dep. See the dependency policy below.

## Repository state (IMPORTANT)

This repo is a **work in progress** — a refactor has been agreed but not yet started.

- **In git**: `.gitignore`, `LICENSE`, `plans/refactor-plan.md`.
- **On disk, NOT yet in git**: the original files — `ddns-simple-server`, `ddns-simple-server.ini`,
  `ddns-simple-server.service`, `generate_hash.sh`, `update_dns_record.sh`. These are the
  pre-refactor baseline; they will be re-added during the refactor in their modern form.
- **`plans/refactor-plan.md`** describes the target project end-to-end. Treat it as authoritative
  for design decisions.

Do **not** assume the original files are meant to be committed as-is; they are legacy code being rewritten.

## Current code (pre-refactor)

`ddns-simple-server` is a single, unstructured Python file. As of now it:

1. Reads `/etc/ddns-simple-server/ddns-simple-server.ini` (`ConfigParser`).
2. Double-forks to daemonize, drops privileges to the configured `user`/`group`, writes a PID file.
3. Serves `http.server` on `port`; accepts `POST /` with `username` + `password`.
4. Authenticates against a per-user sha-512 `crypt()` hash (`chash` in the `[dnsrecord]` section).
5. If the client IP changed since last time, runs `nsupdate -k <keyfile>` to replace the zone's **A**
   record and a **TXT** record (TXT holds a "Last changed" timestamp).

Config sections: `[DDNS-OPTIONS]` (`listen`, `log_file`, `port`, `zone`, `user`, `group`) and one
section per user (record name == section name; FQDN = `<name>.<zone>`), each with `chash` and `key`.

## Target code (the refactor)

A proper Python package (`src` layout, `pyproject.toml`, console entry point `ddns-simple-server`).

- **Web layer**: stdlib `http.server.ThreadingHTTPServer` (zero runtime deps). Dual-stack:
  an IPv4 `listen` address binds `AF_INET`; an IPv6 address (e.g. `::`) binds `AF_INET6`
  with `IPV6_V6ONLY=0` (IPv6 primary, IPv4 via IPv4-mapped addresses). `listen` must be a
  literal IP (validated in `config.py`).
- **Auth**: per-user **API key + HMAC-SHA256** signed requests (no cleartext passwords).
- **Records**: **A, AAAA, TXT**, chosen per user; idempotent (skip unchanged records).
- **Config**: keep INI, extended (see §5 of the plan).
- **Deployment**: **systemd-first**, foreground, `Type=simple` (optional `Type=notify` via
  `systemd-python`); optional `--fork` for non-systemd hosts. No PID file unless `--fork`.
- **TLS**: **outsourced** — run behind a front proxy (httpd/nginx/caddy) that terminates TLS; the
  service speaks cleartext HTTP only.
- **Testing**: `pytest`; runtime deps stay at zero.

See `plans/refactor-plan.md` §4–§11 for the full design, config schema, and ordered checklist.

## Repository layout (planned)

```
ddns-simple-server/
├── AGENTS.md                        # AI/agent-oriented project guide
├── pyproject.toml                   # setuptools, src layout, console entry point, pytest extra
├── MANIFEST.in                      # sdist file list (setuptools does not bundle the git tree)
├── README.md                        # install / config / client / systemd / security
├── LICENSE                          # GPLv3 (present)
├── .gitignore                       # present
├── .github/workflows/
│   └── release.yml                  # tag-triggered GitHub Release (v*/b* tags)
├── plans/
│   └── refactor-plan.md             # source of truth for the refactor (present)
├── src/ddns_simple_server/
│   ├── __init__.py
│   ├── __main__.py                  # argparse + orchestration (entry: ddns-simple-server)
│   ├── config.py                    # INI parsing + validation
│   ├── auth.py                      # API-key registry + HMAC verify + rate limit
│   ├── dns.py                       # nsupdate request building + execution
│   ├── server.py                    # HTTP handler, routing, JSON responses
│   └── daemon.py                    # logging, fork, pidfile, signals
├── tests/                           # test_config, test_auth, test_dns, test_server
├── etc/ddns-simple-server/          # example config + keys/ (0600)
├── systemd/                         # server unit (Type=simple/notify) + ddns-update.service/.timer
                                     # (user units for the client side; not installed by the RPM)
└── scripts/                         # generate_api_key.sh, update_dns_record.sh (signed client),
                                     # update_dns_record_auto.sh (auto-detects default-route IPs)
```

Package name `ddns-simple-server` → import package `ddns_simple_server`; console command
`ddns-simple-server` (`ddns_simple_server.__main__:main`).

## Build / run / install

### Current (legacy) daemon
Run as root (it drops privileges itself); it daemonizes by default.

```bash
python3 /path/to/ddns-simple-server      # needs root to bind + drop privileges
```

Requires an INI at `/etc/ddns-simple-server/ddns-simple-server.ini` and a `named` reachable via
`nsupdate` on localhost with a per-user TSIG key file.

### Refactored project (once implemented)
```bash
pip install -e .            # install the package + console entry point
pip install -e ".[dev]"     # also install pytest
./run_tests.sh              # run the test suite (the commit gate; sets PYTHONPATH=src)
ddns-simple-server --config /path/to/ddns-simple-server.ini
```

## RPM packaging (fedpkg)

The package is packaged for Fedora/RHEL via `ddns-simple-server.spec` at the repo root.

- **Guidelines** (authoritative for any change to the spec):
  - Fedora Packaging Guidelines: https://docs.fedoraproject.org/en-US/packaging-guidelines/
  - RPM Packaging Guide: https://rpm-packaging-guide.github.io/
- **Build tool**: use **`fedpkg`** (local/mock builds, `fedpkg srpm`), **never `rpmbuild`
  directly** — mock provides the clean buildroot the spec assumes.
- **Source**: the **sdist** attached to the GitHub Release (tag `b<version>` / `v<version>`),
  rebuilt from source per the guidelines. The pre-built wheel is ignored. When bumping
  `Version`, update `%global gh_tag` and `Source0` to match the tag you push.
- **Versioning**: `%autorelease` + `%autochangelog` (rpmautospec). Do **not** hand-write
  `Release:` numbers or changelog entries — rpmautospec derives them from git history/tags.
- **Build backend**: **setuptools** (not hatchling) — EL repos do not package hatchling for their
  python3.14 stack, so `python3.14dist(hatchling)` buildrequires cannot be satisfied there. The
  sdist file set is maintained by `MANIFEST.in` (unlike hatchling, setuptools does not bundle the
  whole git tree); keep it in sync when adding files the spec consumes (`systemd/`, `etc/`,
  `scripts/`, `tests/`).
- **Python version**: EL9's stock `python3` is 3.9, below `requires-python >=3.12`, so the spec
  builds against the python3.14 stack on EL9 only (`%if 0%{?rhel} == 9`), via the overridable
  global `el9_python_version` (default `3.14`; override with
  `rpmbuild --define 'el9_python_version X.Y'`). EL10 (stock python3.12) and Fedora need nothing.
- **Service account**: the `ddns` user/group are created via a **sysusers.d snippet**
  (`/usr/lib/sysusers.d/ddns-simple-server.conf`: explicit `g` line + `u!` = fully locked
  user whose primary group is `ddns`), generated inline in `%install`. The `!` suffix needs
  systemd ≥ 257 and is omitted on EL9 (systemd 252–255) via `%if 0%{?rhel} == 9`. rpm ≥ 4.20
  runs `systemd-sysusers` before unpacking the payload, so `%attr(0600,ddns,ddns)` on the
  config resolves. Do **not** add `useradd` scriptlets.
- **Config**: `/etc/ddns-simple-server/ddns-simple-server.ini` is `%config(noreplace)` and
  mode `0600` owned by `ddns` (it can hold inline API keys); the `keys/` dir is `0700`.

### Build / test workflow

```bash
fedpkg srpm                              # parse the spec + bundle sources into an SRPM
rpmlint ddns-simple-server-*.src.rpm     # MANDATORY gate — see below
fedpkg local                             # full local build via mock (needs mock + buildroot)
```

**Mandatory rpmlint step**: run `rpmlint` on the freshly built **SRPM** *before* any build/test
step. The SRPM embeds the spec, so this one invocation runs the spec-file checks too — including
`macro-in-comment` (a `%`-macro sequence inside a `#` comment), undefined macros, and bad `%files`
entries — plus the package/tag checks. Pass the SRPM as the **single** argument: rpmlint then
auto-loads `ddns-simple-server.rpmlintrc` from this directory (it only auto-loads when exactly one
file/folder is given). Treat a non-clean rpmlint run as a blocker: fix the finding, or add a
justified `addFilter(r"...")` line to `ddns-simple-server.rpmlintrc`, before proceeding. The
current rpmlintrc filters only known spell-checker false positives (`nsupdate`, `systemd`,
`sysusers`, `nginx`, `cleartext`); keep that list minimal.

## Testing

- **Gate**: `./run_tests.sh` (repo root) is the sanctioned way to run the suite — it sets
  `PYTHONPATH=src` so the src-layout package resolves without an editable install. A change is
  only considered successful and ready to commit when the **full** suite passes with this
  command; do not rely on a bare `pytest` (it fails without the package installed or on path).
- Test framework: **pytest** (dev-only). Runtime deps remain stdlib-only.
- `tests/test_config.py` — parse/validate valid + invalid configs; fail-fast on missing `key`/`api_key`.
- `tests/test_auth.py` — HMAC verify (correct/incorrect key, tampered params, stale timestamp), `hmac.compare_digest`.
- `tests/test_dns.py` — nsupdate request-string building for A/AAAA/TXT and idempotency (no subprocess).
- `tests/test_server.py` — spin up `ThreadingHTTPServer` in a thread, drive it with `urllib` as a signed client, assert JSON/status; stub `dns.update` to avoid real nsupdate.

## Development conventions

- **Python 3.12+**. No Python 2/3 compatibility shims.
- **GPLv3**. Keep the license header intent; do not relicense.
- **Dependency policy — "as simple as possible, but as complex as necessary."** Third-party deps are
  allowed, but each must be justified by a concrete need the stdlib cannot reasonably meet; adding a
  dep merely because it exists is a quality regression. Ubiquity (distro-default packages) lowers the
  bar. Currently that means: **zero runtime deps**, only `systemd-python` (optional, guarded import)
  and `pytest` (dev).
- Prefer stdlib (`http.server`, `configparser`, `subprocess`, `logging`, `hmac`).
- **systemd-first**: foreground by default; only `--fork` daemonizes.
- Write tests for behavior; keep the client/server boundary explicit.
- **Releases**: pushing a tag `vMAJOR.MINOR.PATCH` (stable) or `bMAJOR.MINOR.PATCH` (pre-release)
  triggers `.github/workflows/release.yml`. It builds the wheel/sdist, validates the tag against the
  version in `src/ddns_simple_server/__init__.py` (`__version__` is the single source of truth;
  `pyproject.toml` declares the version as dynamic and setuptools reads it from that file), then creates
  a GitHub Release with the built artifacts. `b*` tags produce a pre-release. Nothing is published
  to PyPI.

## Gotchas / known issues in the current code (fixed in the refactor)

- **`crypt` is removed in Python 3.13+** — the legacy daemon uses `from crypt import crypt`, so it will
  not even import on 3.13+. The refactor moves to HMAC API keys and drops password hashing entirely.
- **`NameError`** in the key-missing path: `... % (user, config_file)` references an undefined `user`
  (should be `username`).
- **Non-constant-time password compare** (`chash == crypt(...)`) — replaced by `hmac.compare_digest`.
- **Module-level mutable `nsupdate_cmd` list** mutated per request (`cmd[2] = key`) — unsafe under the
  threaded server. Refactor builds a fresh command list per call.
- **`sys.stdout = log_file`** logging hack — replaced by the `logging` module + `FileHandler`.
- **No IPv6**; refactor adds AAAA. **No rate limiting**; refactor adds an optional limiter.
- **No startup validation** that a user's `key`/`api_key` (or file existence) is present — refactor validates + fails fast.
- **`del password`** gives false security (doesn't clear memory); adopt a clear secret-handling policy.

## Key pointers

- **Refactor plan (authoritative)**: `plans/refactor-plan.md`.
- **License**: `LICENSE` (GPLv3).
- **Legacy baseline (untracked)**: `ddns-simple-server`, `ddns-simple-server.ini`,
  `ddns-simple-server.service`, `generate_hash.sh`, `update_dns_record.sh`.
- **README** and **`AGENTS.md`** are refactor deliverables — create them as part of the refactor.
