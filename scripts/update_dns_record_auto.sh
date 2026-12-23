#!/usr/bin/env bash
#
# update_dns_record_auto.sh — auto-detecting DDNS client for ddns-simple-server.
#
# Detects the interface used as the default gateway, reads its primary global IPv4 and
# IPv6 addresses, then signs and POSTs them to the server's /update endpoint — the same
# HMAC-SHA256 scheme as update_dns_record.sh, but with no manual IP configuration.
# Suitable for cron/systemd timers on the host whose records should track its addresses.
#
# Usage:
#   update_dns_record_auto.sh \
#     --url https://dns.example.com \
#     --username dnsrecord \
#     --api-key-file /etc/ddns-simple-server/keys/dnsrecord.apikey
#
# Optional overrides: --iface IFACE, --ipv4 ADDR, --ipv6 ADDR, --endpoint PATH.
# Only one of --api-key / --api-key-file is required.

set -euo pipefail

url=""
username=""
ipv4=""
ipv6=""
iface=""
api_key=""
api_key_file=""
endpoint="/update"

usage() {
    cat <<'EOF'
usage: update_dns_record_auto.sh --url URL --username NAME (--api-key KEY | --api-key-file FILE)
                                 [--iface IFACE] [--ipv4 IPv4] [--ipv6 IPv6] [--endpoint /update]

Detects the default-gateway interface and its primary global IPv4/IPv6 addresses unless
overridden with --iface/--ipv4/--ipv6. At least one address must be available.
EOF
}

die() { echo "update_dns_record_auto.sh: $*" >&2; exit 2; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --url)          url="${2:-}";  shift 2 ;;
        --username)     username="${2:-}"; shift 2 ;;
        --iface)        iface="${2:-}"; shift 2 ;;
        --ipv4)         ipv4="${2:-}"; shift 2 ;;
        --ipv6)         ipv6="${2:-}"; shift 2 ;;
        --api-key)      api_key="${2:-}"; shift 2 ;;
        --api-key-file) api_key_file="${2:-}"; shift 2 ;;
        --endpoint)     endpoint="${2:-}"; shift 2 ;;
        -h|--help)      usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

[ -n "$url" ] || die "--url is required"
[ -n "$username" ] || die "--username is required"
{ [ -n "$api_key" ] || [ -n "$api_key_file" ]; } || die "provide --api-key or --api-key-file"

if [ -n "$api_key_file" ]; then
    [ -f "$api_key_file" ] || die "api key file not found: $api_key_file"
    api_key=$(tr -d '[:space:]' < "$api_key_file")
fi

# --- Address detection ---------------------------------------------------------

# The interface carrying the default route (first default route wins, as `ip route`
# lists them in preference order). Falls back to the IPv6 default route.
detect_iface() {
    local routes dev
    routes=$(ip -4 route show default 2>/dev/null) || routes=""
    dev=$(printf '%s\n' "$routes" |
        awk '/default/ { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); exit } }')
    if [ -n "$dev" ]; then
        printf '%s\n' "$dev"
        return 0
    fi
    routes=$(ip -6 route show default 2>/dev/null) || routes=""
    printf '%s\n' "$routes" |
        awk '/default/ { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); exit } }'
}

# First global IPv4 address on the interface (prefix stripped).
detect_ipv4() {
    local addrs
    addrs=$(ip -4 -o addr show dev "$1" scope global 2>/dev/null) || addrs=""
    printf '%s\n' "$addrs" | awk '{ print $4; exit }' | cut -d/ -f1
}

# First global IPv6 address on the interface, preferring stable addresses: skip
# privacy-extension (temporary) and deprecated ones when alternatives exist.
detect_ipv6() {
    local addrs stable
    addrs=$(ip -6 -o addr show dev "$1" scope global 2>/dev/null) || addrs=""
    [ -n "$addrs" ] || return 0
    stable=$(printf '%s\n' "$addrs" |
        awk '$0 !~ /temporary/ && $0 !~ /deprecated/ { print $4; exit }' | cut -d/ -f1)
    if [ -n "$stable" ]; then
        printf '%s\n' "$stable"
    else
        # No stable address; take the first global one anyway.
        printf '%s\n' "$addrs" | awk '{ print $4; exit }' | cut -d/ -f1
    fi
}

if [ -z "$iface" ]; then
    iface=$(detect_iface)
    [ -n "$iface" ] || die "no default route found; pass --iface explicitly"
fi

if [ -z "$ipv4" ]; then
    ipv4=$(detect_ipv4 "$iface")
fi
if [ -z "$ipv6" ]; then
    ipv6=$(detect_ipv6 "$iface")
fi

if [ -z "$ipv4" ] && [ -z "$ipv6" ]; then
    die "no global IPv4/IPv6 address found on interface $iface"
fi
[ -n "$ipv4" ] || echo "update_dns_record_auto.sh: warning: no global IPv4 on $iface; updating AAAA only" >&2
[ -n "$ipv6" ] || echo "update_dns_record_auto.sh: warning: no global IPv6 on $iface; updating A only" >&2

echo "update_dns_record_auto.sh: interface $iface, ipv4=${ipv4:-<none>}, ipv6=${ipv6:-<none>}" >&2

# --- Signed request (mirrors update_dns_record.sh) ----------------------------

# Current epoch seconds (the server validates |now - timestamp| <= signature_ttl).
timestamp=$(date +%s)

# Canonical string must match the server's compute_signature exactly:
#   <timestamp>\nusername=<username>\nipv4=<ipv4 or ''>\nipv6=<ipv6 or ''>
canonical=$(printf '%s\nusername=%s\nipv4=%s\nipv6=%s' \
    "$timestamp" "$username" "$ipv4" "$ipv6")

# HMAC-SHA256 over the canonical bytes, keyed by the secret. We pass the key as hex to
# openssl so any byte value is safe.
secret_hex=$(printf '%s' "$api_key" | od -An -tx1 | tr -d ' \n')
signature=$(printf '%s' "$canonical" | \
    openssl dgst -sha256 -mac HMAC -macopt "hexkey:${secret_hex}" | awk '{print $NF}')
[ -n "$signature" ] || die "failed to compute signature"

body_args=(
    --data-urlencode "username=${username}"
    --data-urlencode "ipv4=${ipv4}"
    --data-urlencode "ipv6=${ipv6}"
    --data-urlencode "api_key=${api_key}"
    --data-urlencode "timestamp=${timestamp}"
    --data-urlencode "signature=${signature}"
)

# Capture body + HTTP status so failures (4xx/5xx, connection errors) exit non-zero.
response=$(curl -sS -w '\n%{http_code}' -X POST "${url%/}${endpoint}" "${body_args[@]}") ||
    die "curl request failed"
http_code=${response##*$'\n'}
body=${response%$'\n'*}

echo "$body"
case "$http_code" in
    2??) exit 0 ;;
    *)   die "server responded with HTTP $http_code" ;;
esac