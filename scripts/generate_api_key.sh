#!/usr/bin/env bash
#
# generate_api_key.sh — create a random API key (HMAC secret) for ddns-simple-server.
#
# Usage:
#   generate_api_key.sh                 # print a new key to stdout
#   generate_api_key.sh PATH            # write the key to PATH (0600) and print it
#
# The key is a 32-byte random value encoded as hex. It is the shared HMAC-SHA256 secret;
# keep it private (0600) and never commit it.

set -euo pipefail

if [ "$#" -gt 1 ]; then
    echo "usage: $0 [PATH]" >&2
    exit 2
fi

if command -v openssl >/dev/null 2>&1; then
    key=$(openssl rand -hex 32)
else
    key=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
fi

if [ "$#" -eq 1 ]; then
    path=$1
    umask 077
    printf '%s\n' "$key" > "$path"
    chmod 600 "$path"
    echo "wrote API key to $path" >&2
fi

printf '%s\n' "$key"
