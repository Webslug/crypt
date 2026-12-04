#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"

if [[ $# -gt 1 ]]; then
  echo "Usage: genkey.sh [KEYFILE]" >&2
  exit 2
fi

exec python3 "$DIR/crypt.py" genkey "$@"
