#!/usr/bin/env bash

# Initialize AIDE database and schedule regular checks for SecWatch hosts.

set -euo pipefail

if ! command -v aide >/dev/null 2>&1; then
  echo "AIDE is not installed. Install with: sudo apt install aide" >&2
  exit 1
fi

sudo aideinit
sudo mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db

cat <<'CRON' | sudo tee /etc/cron.d/aide-check >/dev/null
# Run daily AIDE check at 04:00
0 4 * * * root /usr/bin/aide --check >> /var/log/aide/aide.log 2>&1
CRON

echo "AIDE initialized and daily check scheduled."
