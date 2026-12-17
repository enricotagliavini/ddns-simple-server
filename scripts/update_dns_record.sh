#!/usr/bin/env bash
#
# update_dns_record.sh — signed DDNS client for ddns-simple-server.
#
# Signs a request with the user's HMAC-SHA256 API key and POSTs it to the server's
# /update endpoint. The signature covers timestamp + username + ipv4 + ipv6 (matching the
# server's compute_signature), so tampering or replay is rejected.
#
# Usage:
#   update_dns_record.sh \
#     --url https://dns.example.com \
#     --username dnsrecord \
#     --api-key-file /etc/ddns-simple-server/keys/dnsrecord.apikey \
#     --ipv4 203.0.113.7 \
#     --ipv6 2001:db8::7
#
# Only one of --api-key / --api-key-file is required.

set -euo pipefail

url=""
username=""
ipv4=""
ipv6=""
api_key=""
api_key_file=""
endpoint="/update"

usage() {
    cat <<'EOF'
usage: update_dns_record.sh --url URL --username NAME (--api-key KEY | --api-key-file FILE)
                            [--ipv4 IPv4] [--ipv6 IPv6] [--endpoint /update]
EOF
}

die() { echo "update_dns_record.sh: $*" >&2; exit 2; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --url)          url="${2:-}";  shift 2 ;;
        --username)     username="${2:-}"; shift 2 ;;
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

curl -sS -X POST "${url%/}${endpoint}" "${body_args[@]}"
