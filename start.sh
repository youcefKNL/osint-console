#!/usr/bin/env bash
# Lanceur Linux/macOS : venv + dépendances, puis démarre sur http://127.0.0.1:8800
set -euo pipefail
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "python3 requis"; exit 1; }
if [ ! -d .venv ]; then
  python3 -m venv .venv
  ./.venv/bin/pip install -q --upgrade pip
  ./.venv/bin/pip install -q -r requirements.txt
fi
export OSINT_HOST="${OSINT_HOST:-127.0.0.1}" OSINT_PORT="${OSINT_PORT:-8800}"
echo "[*] OSINT Console -> http://$OSINT_HOST:$OSINT_PORT  (Ctrl+C pour arreter)"
exec ./.venv/bin/uvicorn app.main:app --host "$OSINT_HOST" --port "$OSINT_PORT"
