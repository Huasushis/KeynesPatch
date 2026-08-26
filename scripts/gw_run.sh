#!/usr/bin/env bash
# 启动历史 v2 聚合网关。从 .env 读取上游凭据；默认仅监听 loopback。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

cd "$ROOT"

# shellcheck disable=SC1091
if [ -r "$ROOT/.env" ]; then
  set -a
  source "$ROOT/.env"
  set +a
fi

UPSTREAM_BASE="${UPSTREAM_BASE:-${BASE_URL:-}}"
UPSTREAM_KEY="${UPSTREAM_KEY:-${API_KEY:-}}"
UPSTREAM_MODEL="${UPSTREAM_MODEL:-${MODEL:-deepseek-v4-flash}}"
if [ -z "$UPSTREAM_BASE" ]; then
  echo "missing UPSTREAM_BASE or BASE_URL (copy .env.example to .env)" >&2
  exit 2
fi
export UPSTREAM_BASE UPSTREAM_KEY UPSTREAM_MODEL
export GATEWAY_N="${GATEWAY_N:-0}"
export GATEWAY_STATE_FILE="${GATEWAY_STATE_FILE:-$ROOT/work/gateway_state.json}"
export GATEWAY_EVENTS_FILE="${GATEWAY_EVENTS_FILE:-$ROOT/work/gateway_events.jsonl}"
PORT="${GATEWAY_PORT:-${1:-9100}}"
HOST="${GATEWAY_HOST:-127.0.0.1}"
if [[ "$HOST" != "127.0.0.1" && "$HOST" != "localhost" && "$HOST" != "::1" ]]; then
  if [[ "${GATEWAY_ALLOW_PUBLIC_BIND:-}" != "I_UNDERSTAND" ]]; then
    echo "refusing non-loopback legacy gateway bind without GATEWAY_ALLOW_PUBLIC_BIND=I_UNDERSTAND" >&2
    exit 2
  fi
fi
PYTHON_BIN="${PYTHON_BIN:-$ROOT/.venv/bin/python}"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3)"
fi

exec "$PYTHON_BIN" -m uvicorn gateway.gateway_app:app --host "$HOST" --port "$PORT"
