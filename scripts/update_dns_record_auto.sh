#!/usr/bin/env bash
#
# update_dns_record_auto.sh — auto-detecting DDNS client for ddns-simple-server.
#
# Detects the interface used as the default gateway, reads its primary global IPv6
# address, then signs and POSTs it to the server's /update endpoint — the same
# HMAC-SHA256 scheme as update_dns_record.sh, but with no manual IP configuration.
# IPv4 is not detected locally: a host's local IPv4 is typically a private (RFC 1918)
# address behind NAT and unreachable from the internet. Instead the client sends the
# special value ipv4=auto and the server updates the A record from the client's IPv4
# address — the address the server actually sees (a reverse proxy's forwarding header
# when present, else the connection peer; e.g. the public IP of the NAT gateway).
# Suitable for cron/systemd timers on the host whose records should track its addresses.
#
# Usage:
#   update_dns_record_auto.sh \
#     --url https://dns.example.com \
#     --username dnsrecord \
#     --api-key-file /etc/ddns-simple-server/keys/dnsrecord.apikey
#
# Optional overrides: --iface IFACE, --ipv6 ADDR, --endpoint PATH.
# Only one of --api-key / --api-key-file is required.

set -euo pipefail

url=""
username=""
ipv6=""
iface=""
api_key=""
api_key_file=""
endpoint="/update"

usage() {
    cat <<'EOF'
usage: update_dns_record_auto.sh --url URL --username NAME (--api-key KEY | --api-key-file FILE)
                                 [--iface IFACE] [--ipv6 IPv6] [--endpoint /update]

Detects the default-gateway interface and its primary global IPv6 address unless
overridden with --iface/--ipv6. IPv4 is requested with the special value ipv4=auto:
the server updates the A record from the client's IPv4 address.
EOF
}

die() { echo "update_dns_record_auto.sh: $*" >&2; exit 2; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --url)          url="${2:-}";  shift 2 ;;
        --username)     username="${2:-}"; shift 2 ;;
        --iface)        iface="${2:-}"; shift 2 ;;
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

if [ -z "$ipv6" ]; then
    ipv6=$(detect_ipv6 "$iface")
fi

# No IPv6 is not fatal: the request still updates the A record, because the server
# fills it in from the client's IPv4 address.
[ -n "$ipv6" ] || echo "update_dns_record_auto.sh: warning: no global IPv6 on $iface; AAAA not updated (server uses the detected client IPv4 for the A record)" >&2

echo "update_dns_record_auto.sh: interface $iface, ipv6=${ipv6:-<none>}" >&2

# --- Signed request (mirrors update_dns_record.sh) ----------------------------

# Current epoch seconds (the server validates |now - timestamp| <= signature_ttl).
timestamp=$(date +%s)

# Canonical string must match the server's compute_signature exactly:
#   <timestamp>\nusername=<username>\nipv4=auto\nipv6=<ipv6 or ''>
# ipv4=auto is signed as-is; the server substitutes the incoming connection's IPv4
# only after verifying the signature.
canonical=$(printf '%s\nusername=%s\nipv4=auto\nipv6=%s' \
    "$timestamp" "$username" "$ipv6")

# HMAC-SHA256 over the canonical bytes, keyed by the secret. We pass the key as hex to
# openssl so any byte value is safe.
secret_hex=$(printf '%s' "$api_key" | od -An -tx1 | tr -d ' \n')
signature=$(printf '%s' "$canonical" | \
    openssl dgst -sha256 -mac HMAC -macopt "hexkey:${secret_hex}" | awk '{print $NF}')
[ -n "$signature" ] || die "failed to compute signature"

body_args=(
    --data-urlencode "username=${username}"
    --data-urlencode "ipv4=auto"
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