#!/usr/bin/env bash
# Runs NetScan inside its own virtual environment (no activation needed).
#   ./run.sh --demo
#   ./run.sh -t 192.168.1.0/24
#   sudo ./run.sh            (root: also shows MAC addresses)
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$DIR/.venv/bin/python"

if [ ! -x "$PY" ]; then
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    echo "[!] NetScan is not set up yet. Run this first (without sudo):  bash setup.sh" >&2
    exit 1
  fi
  echo "[*] First run - setting things up ..."
  bash "$DIR/setup.sh" --yes || exit 1
  echo
fi

exec "$PY" "$DIR/netscan.py" "$@"
