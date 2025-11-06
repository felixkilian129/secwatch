#!/usr/bin/env bash

# Simple helper to remove an IP ban inserted by secwatch-ban.sh.

set -euo pipefail

IP="${1:-}"

if [[ -z "${IP}" ]]; then
  echo "Usage: $0 <ip-address>" >&2
  exit 1
fi

iptables -D INPUT -s "${IP}" -j DROP || true
echo "$(date --iso-8601=seconds) unbanned ${IP}" >> /var/log/secwatch-ban.log
