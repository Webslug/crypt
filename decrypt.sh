#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"

usage() {
  echo "Usage: decrypt.sh FILE [KEYFILE]" >&2
  exit 2
}

fail() {
  echo "$1" >&2
  if [[ ! -t 1 ]] && command -v zenity >/dev/null 2>&1; then
    zenity --error --title="Crypt" --text="$1" 2>/dev/null || true
  fi
  exit 1
}

[[ $# -eq 1 || $# -eq 2 ]] || usage
[[ -e "$1" ]] || fail "file not found: $1"

err="$(python3 "$DIR/crypt.py" decrypt "$@" 2>&1)" || fail "$err"
if [[ -n "$err" ]]; then
  echo "$err"
fi
