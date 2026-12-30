#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export OPSDECK_HOST="${OPSDECK_HOST:-0.0.0.0}"
#export OPSDECK_HOST="${OPSDECK_HOST:-127.0.0.1}"
python3 generate_config.py
exec python3 app/server.py "$@"
