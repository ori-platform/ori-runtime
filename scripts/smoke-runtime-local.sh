#!/usr/bin/env bash
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CONFIG_FILE="${1:-}"
RUN_SECONDS="${2:-8}"
SMOKE_DIR="$ROOT_DIR/.smoke"
LOG_FILE="${3:-$SMOKE_DIR/ori-local.log}"
PRETTY_MODE="${ORI_PRETTY_LOGS:-auto}"

if [[ -z "$CONFIG_FILE" ]]; then
  platform="$(uname -s || echo unknown)"
  if [[ "$platform" == "Darwin" && -f "ori.local.yaml" ]]; then
    CONFIG_FILE="ori.local.yaml"
  elif [[ -f "ori.yaml" ]]; then
    CONFIG_FILE="ori.yaml"
  elif [[ "$platform" == "Linux" && -f "ori.linux.yaml.example" ]]; then
    CONFIG_FILE="ori.linux.yaml.example"
  else
    CONFIG_FILE="ori.local.yaml"
  fi
fi

use_pretty=0
case "${PRETTY_MODE}" in
  1|true|TRUE|yes|YES|on|ON)
    use_pretty=1
    ;;
  auto|AUTO|"")
    if [[ -t 1 ]]; then
      use_pretty=1
    fi
    ;;
esac

if [[ "$use_pretty" -eq 1 ]]; then
  C_RESET=$'\033[0m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
  C_CYAN=$'\033[36m'
else
  C_RESET=""
  C_RED=""
  C_GREEN=""
  C_YELLOW=""
  C_BLUE=""
  C_CYAN=""
fi

print_color() {
  local color="$1"
  shift
  printf "%s%s%s\n" "$color" "$*" "$C_RESET"
}

if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "❌ Config file not found: $CONFIG_FILE"
  echo "   Pass an explicit config file as arg #1."
  echo "   Example (Linux):  bash scripts/smoke-runtime-local.sh ori.yaml"
  echo "   Example (macOS):  bash scripts/smoke-runtime-local.sh ori.local.yaml"
  echo "   Linux quickstart: cp ori.linux.yaml.example ori.yaml"
  exit 1
fi

if [[ ! -d ".venv" ]]; then
  echo "❌ .venv not found. Create/activate your virtual env first."
  exit 1
fi

# shellcheck disable=SC1091
source .venv/bin/activate
export ORI_AUTOLOAD_DOTENV="${ORI_AUTOLOAD_DOTENV:-true}"

# Each smoke run starts from an empty installation of its own, under .smoke/
# only: nothing beside the caller's config is read as state or deleted. The
# config is copied into .smoke/conf/ (with its .env when ORI_AUTOLOAD_DOTENV
# is set), so the runtime's store, evidence key and log land there, and its
# configuration record under .smoke/state. Relative paths in the copied
# config anchor to .smoke/conf/, not to the original's directory.
SMOKE_CONF="$SMOKE_DIR/conf"
STATE_HOME="$SMOKE_DIR/state"
if [[ -L "$SMOKE_DIR" ]]; then
  echo "❌ $SMOKE_DIR is a symlink; the smoke run deletes only inside a real .smoke/ directory."
  exit 1
fi
SOURCE_DIR="$(cd "$(dirname "$CONFIG_FILE")" && pwd -P)"
SMOKE_CONFIG="$SMOKE_CONF/$(basename "$CONFIG_FILE")"
if [[ -d "$SMOKE_CONF" && "$SOURCE_DIR" == "$(cd "$SMOKE_CONF" && pwd -P)" ]]; then
  echo "❌ Pass the original config, not the copy in $SMOKE_CONF."
  exit 1
fi
rm -rf "$SMOKE_CONF" "$STATE_HOME"
mkdir -p "$SMOKE_CONF" "$(dirname "$LOG_FILE")"
cp "$CONFIG_FILE" "$SMOKE_CONFIG"
case "${ORI_AUTOLOAD_DOTENV}" in
  1|true|TRUE|yes|YES|on|ON)
    if [[ -f "$SOURCE_DIR/.env" ]]; then
      (umask 077 && cp "$SOURCE_DIR/.env" "$SMOKE_CONF/.env")
      trap 'rm -f "$SMOKE_CONF/.env"' EXIT
    fi
    ;;
esac
export XDG_STATE_HOME="$STATE_HOME"

print_color "$C_BLUE" "▶ Running runtime smoke test"
echo "  config:   $CONFIG_FILE (run as $SMOKE_CONFIG)"
echo "  duration: ${RUN_SECONDS}s"
echo "  log:      $LOG_FILE"
echo "  state:    $SMOKE_CONF, record under $STATE_HOME"
echo "  pretty:   ${PRETTY_MODE}"

python -m ori.runtime --config "$SMOKE_CONFIG" >"$LOG_FILE" 2>&1 &
RUNTIME_PID=$!

sleep "$RUN_SECONDS"
kill -INT "$RUNTIME_PID" 2>/dev/null || true
wait "$RUNTIME_PID" || true

echo
print_color "$C_BLUE" "▶ Key runtime lines"
key_lines="$(grep -E "config loaded|local SLM enabled|event loop ready|shutdown initiated|shutdown complete|reasoning pipeline failed| ERROR | WARNING " "$LOG_FILE" || true)"
if [[ -n "$key_lines" ]]; then
  while IFS= read -r line; do
    case "$line" in
      *"reasoning pipeline failed"*|*" ERROR "*)
        print_color "$C_RED" "$line"
        ;;
      *" WARNING "*)
        print_color "$C_YELLOW" "$line"
        ;;
      *"shutdown complete"*|*"event loop ready"*)
        print_color "$C_GREEN" "$line"
        ;;
      *"config loaded"*|*"local SLM enabled"*)
        print_color "$C_CYAN" "$line"
        ;;
      *)
        echo "$line"
        ;;
    esac
  done <<< "$key_lines"
else
  print_color "$C_YELLOW" "No key lines matched."
fi

if grep -q "reasoning pipeline failed" "$LOG_FILE"; then
  echo
  print_color "$C_RED" "❌ Smoke test failed: reasoning pipeline error detected"
  exit 2
fi

required=(
  "config loaded"
  "local SLM enabled"
  "event loop ready"
  "shutdown initiated"
)

missing=0
for line in "${required[@]}"; do
  if ! grep -q "$line" "$LOG_FILE"; then
    print_color "$C_RED" "❌ Missing expected log line: $line"
    missing=1
  fi
done

if [[ "$missing" -ne 0 ]]; then
  echo
  print_color "$C_RED" "❌ Smoke test failed: missing required startup/shutdown markers"
  exit 3
fi

if ! grep -q "shutdown complete" "$LOG_FILE"; then
  print_color "$C_YELLOW" "⚠️  shutdown complete marker not seen (short run). This is non-fatal for smoke."
fi

echo
print_color "$C_GREEN" "✅ Smoke test passed"
