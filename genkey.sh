#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
KEY="${1:-$DIR/enc.key}"

usage() {
  echo "Usage: genkey.sh [KEYFILE]" >&2
  exit 2
}

[[ $# -le 1 ]] || usage

if [[ -e "$KEY" ]]; then
  read -r -p "$KEY already exists. Overwrite? [y/N] " ans
  case "$ans" in
    y|Y|yes|YES) ;;
    *) echo "Aborted."; exit 1 ;;
  esac
fi

tmp="$KEY.new.$$"
cleanup() { rm -f "$tmp"; }
trap cleanup EXIT

python3 "$DIR/crypt.py" genkey "$tmp" >/dev/null
mv -f "$tmp" "$KEY"
trap - EXIT
echo "wrote $KEY"
