#!/usr/bin/env bash
# SecureVault live integration run.
#
#  1. Creates a temporary directory with an isolated SQLite database.
#  2. Starts the FastAPI backend (port 8000) and the Vite dev server (port 5173),
#     each in its own process group.
#  3. Runs scripts/integration_test.py through the Vite proxy (as the browser does).
#  4. Stops both servers (the whole process groups), deletes the temporary directory
#     and verifies that nothing was left behind.
#
# backend/securevault.db is never touched.
# Usage:  scripts/run_integration.sh [--json path/to/summary.json]

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Linux/WSL Python: $SECUREVAULT_PYTHON, else backend/.venv (Linux/macOS layout), else
# backend/.venv-linux (WSL alongside a Windows backend/.venv, which has Scripts\ not bin/).
PY="${SECUREVAULT_PYTHON:-}"
if [[ -z "$PY" ]]; then
  for candidate in "$ROOT/backend/.venv/bin/python" "$ROOT/backend/.venv-linux/bin/python"; do
    if [[ -x "$candidate" ]]; then PY="$candidate"; break; fi
  done
fi
if [[ -z "$PY" ]]; then
  echo "ERROR: no Linux virtual environment found (backend/.venv/bin/python or backend/.venv-linux/bin/python)." >&2
  echo "Create one:  cd backend && python3 -m venv .venv-linux && .venv-linux/bin/pip install -r requirements.txt" >&2
  exit 2
fi
# node_modules holds native binaries for ONE platform (whichever ran `npm install`).
if ! ls -d "$ROOT"/frontend/node_modules/@rolldown/binding-linux-* >/dev/null 2>&1; then
  echo "ERROR: frontend/node_modules was installed for another OS (no Linux Rolldown binding), so Vite cannot start here." >&2
  echo "Run the frontend from the OS that ran 'npm install', or reinstall here: cd frontend && npm ci" >&2
  exit 2
fi
REAL_DB="$ROOT/backend/securevault.db"
API_PORT=8000
WEB_PORT=5173
API_PID=""
WEB_PID=""

port_busy() { ss -ltn 2>/dev/null | grep -qE "127\.0\.0\.1:$1 |\*:$1 |0\.0\.0\.0:$1 |\[::\]:$1 "; }

for port in $API_PORT $WEB_PORT; do
  if port_busy "$port"; then
    echo "ERROR: port $port is already in use. Stop the running SecureVault servers first." >&2
    exit 2
  fi
done

real_db_state() { if [[ -e "$REAL_DB" ]]; then sha256sum "$REAL_DB" | cut -c1-16; else echo "absent"; fi; }
REAL_DB_BEFORE="$(real_db_state)"

TMP="$(mktemp -d -t securevault-it-XXXXXX)"
TEST_DB="$TMP/integration.db"
# Must be exported BEFORE the backend starts, so it never opens the real database.
export SECUREVAULT_DB_URL="sqlite:///$TEST_DB"

stop_group() {  # SIGTERM the whole process group, then SIGKILL anything still alive
  local pid="$1"
  [[ -z "$pid" ]] && return
  kill -TERM -- "-$pid" 2>/dev/null || true
  for _ in $(seq 1 50); do kill -0 -- "-$pid" 2>/dev/null || return 0; sleep 0.1; done
  kill -KILL -- "-$pid" 2>/dev/null || true
}

stop_port() {  # fallback: stop OUR server (uvicorn/vite only) still listening on a port
  local port="$1" pid
  for pid in $(ss -ltnp 2>/dev/null | grep -E ":$port " | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u); do
    if ps -o args= -p "$pid" 2>/dev/null | grep -qE "uvicorn app.main:app|vite"; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
  for _ in $(seq 1 50); do port_busy "$port" || return 0; sleep 0.1; done
}

cleanup() {
  stop_group "$WEB_PID"
  stop_group "$API_PID"
  stop_port "$WEB_PORT"
  stop_port "$API_PORT"
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

wait_for() {  # url, name
  for _ in $(seq 1 120); do
    curl -fsS -o /dev/null "$1" 2>/dev/null && return 0
    sleep 0.5
  done
  echo "ERROR: $2 did not become ready at $1" >&2
  return 1
}

echo "Temporary test database: $TEST_DB"
setsid bash -c "cd '$ROOT/backend' && exec '$PY' -m uvicorn app.main:app --host 127.0.0.1 --port $API_PORT --log-level info" \
  > "$TMP/backend.log" 2>&1 &
API_PID=$!
setsid bash -c "cd '$ROOT/frontend' && exec node node_modules/vite/bin/vite.js --host 127.0.0.1 --port $WEB_PORT --strictPort --logLevel warn" \
  > "$TMP/vite.log" 2>&1 &
WEB_PID=$!

wait_for "http://127.0.0.1:$API_PORT/api/health" "FastAPI backend" || { cat "$TMP/backend.log"; exit 1; }
wait_for "http://127.0.0.1:$WEB_PORT/" "Vite dev server" || { cat "$TMP/vite.log"; exit 1; }
echo "Backend PID group $API_PID, Vite PID group $WEB_PID: both ready."

"$PY" "$ROOT/scripts/integration_test.py" \
  --base-url "http://127.0.0.1:$WEB_PORT/api" --db "$TEST_DB" --logs "$TMP/backend.log" "$@"
STATUS=$?

if grep -q "proxy error" "$TMP/vite.log"; then
  echo "Vite proxy errors during the run:"; grep -A2 "proxy error" "$TMP/vite.log"
fi

echo
echo "=== 7. Clean shutdown ==="
cleanup
trap - EXIT INT TERM
sleep 0.5
SHUTDOWN_OK=0
if port_busy $API_PORT || port_busy $WEB_PORT; then echo "  [FAIL] a server port is still in use"; SHUTDOWN_OK=1; else echo "  [PASS] ports $API_PORT and $WEB_PORT are free"; fi
if pgrep -f "uvicorn app.main:app --host 127.0.0.1 --port $API_PORT" >/dev/null || pgrep -f "vite.js --host 127.0.0.1 --port $WEB_PORT" >/dev/null; then
  echo "  [FAIL] server processes are still running"; SHUTDOWN_OK=1
else
  echo "  [PASS] no backend or Vite processes remain"
fi
if [[ -e "$TMP" ]]; then echo "  [FAIL] temporary directory still exists: $TMP"; SHUTDOWN_OK=1; else echo "  [PASS] temporary directory and test database deleted"; fi
REAL_DB_AFTER="$(real_db_state)"
if [[ "$REAL_DB_BEFORE" == "$REAL_DB_AFTER" ]]; then echo "  [PASS] backend/securevault.db untouched ($REAL_DB_AFTER)"; else echo "  [FAIL] backend/securevault.db changed: $REAL_DB_BEFORE -> $REAL_DB_AFTER"; SHUTDOWN_OK=1; fi

if [[ $STATUS -eq 0 && $SHUTDOWN_OK -eq 0 ]]; then echo; echo "INTEGRATION: ALL CHECKS PASSED"; exit 0; fi
echo; echo "INTEGRATION: FAILURES (test exit $STATUS, shutdown $SHUTDOWN_OK)"; exit 1
