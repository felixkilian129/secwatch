#!/usr/bin/env bash

# Simple helper to ban an IP using iptables. Replace with ufw/fail2ban integration as needed.

set -euo pipefail

IP="${1:-}"

if [[ -z "${IP}" ]]; then
  echo "Usage: $0 <ip-address>" >&2
  exit 1
fi

iptables -I INPUT -s "${IP}" -j DROP
echo "$(date --iso-8601=seconds) banned ${IP}" >> /var/log/secwatch-ban.log
