#!/bin/sh
# Start the gateway. On a brand-new database, optionally trust the first tool definitions
# seen (trust-on-first-use) so the demo works out of the box. Every later change to a
# definition is blocked until approved on the dashboard's "Tool pins" page.
set -eu
python -m gateway.cli pins sync
if [ "${AUTO_APPROVE_FIRST_PINS:-0}" = "1" ] && ! python -m gateway.cli pins list | grep -q '^approved'; then
  echo "TOFU: approving first-seen tool definitions (AUTO_APPROVE_FIRST_PINS=1)"
  python -m gateway.cli pins approve-pending
fi
exec python -m gateway.app
