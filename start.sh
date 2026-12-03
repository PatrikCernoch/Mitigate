#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi

echo "Spouštím Mitigace Vulnerabilit na http://127.0.0.1:8000 ..."
exec .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
