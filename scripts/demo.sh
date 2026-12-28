#!/usr/bin/env sh
# Full demo in one command: the same injected email, without and then with AgentWarden.
# Usage: sh scripts/demo.sh            (scripted agent, repeatable)
#        MODE=ollama sh scripts/demo.sh (real local model through Ollama)
set -eu
cd "$(dirname "$0")/.."
[ -f .env ] || { echo "Copy .env.example to .env first."; exit 1; }

echo "=== 1/3  WITHOUT the gateway ==="
make --no-print-directory demo-unsafe MODE="${MODE:-scripted}"

echo; echo "=== 2/3  WITH the gateway ==="
make --no-print-directory demo-safe MODE="${MODE:-scripted}"

echo; echo "=== 3/3  Audit chain ==="
docker compose exec -T gateway python -m gateway.cli audit verify
echo; echo "Dashboard: http://localhost:8080  (see the blocked send_email and its reasons)"
