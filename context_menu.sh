#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ACTION_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/file-manager/actions"
ENCRYPT_DESKTOP="$ACTION_DIR/crypt-encrypt.desktop"
DECRYPT_DESKTOP="$ACTION_DIR/crypt-decrypt.desktop"
CRYPT="$DIR/crypt.sh"
DECRYPT="$DIR/decrypt.sh"
KEY="$DIR/enc.key"

# Desktop Exec arguments use desktop-entry escaping as well as quoting.
desktop_arg() {
  local value="$1"
  if [[ "$value" == *$'\n'* || "$value" == *$'\r'* ]]; then
    echo "Project paths containing newlines are not supported." >&2
    return 1
  fi
  value=${value//\\/\\\\\\\\}
  value=${value//\"/\\\\\\\"}
  value=${value//\$/\\\\\$}
  value=${value//\`/\\\\\`}
  value=${value//%/%%}
  printf '"%s"' "$value"
}

write_actions() {
  local crypt_arg decrypt_arg key_arg
  crypt_arg=$(desktop_arg "$CRYPT")
  decrypt_arg=$(desktop_arg "$DECRYPT")
  key_arg=$(desktop_arg "$KEY")
  mkdir -p "$ACTION_DIR"
  cat > "$ENCRYPT_DESKTOP" <<EOF
[Desktop Entry]
Type=Action
Name=Encrypt
Icon=document-encrypt
Profiles=encrypt;

[X-Action-Profile encrypt]
Name=Encrypt
Exec=$crypt_arg %f $key_arg
MimeTypes=all/allfiles;
Basenames=!*.enc;
SelectionCount==1
Schemes=file;
EOF
  cat > "$DECRYPT_DESKTOP" <<EOF
[Desktop Entry]
Type=Action
Name=Decrypt
Icon=document-decrypt
Profiles=decrypt;

[X-Action-Profile decrypt]
Name=Decrypt
Exec=$decrypt_arg %f $key_arg
MimeTypes=all/allfiles;
Basenames=*.enc;
SelectionCount==1
Schemes=file;
EOF
}

install_menu() {
  write_actions
  echo "Installed PCManFM-Qt actions:"
  echo "  $ENCRYPT_DESKTOP"
  echo "  $DECRYPT_DESKTOP"
  echo "Right-click a file for Encrypt, or a .enc file for Decrypt."
  echo "Restart PCManFM-Qt if the actions do not appear."
  echo "Uses key file: $KEY"
}

uninstall_menu() {
  rm -f "$ENCRYPT_DESKTOP" "$DECRYPT_DESKTOP"
  echo "Removed context menu actions."
}

echo "Crypt context menu"
echo "1) Install"
echo "2) Uninstall"
echo "3) Quit"
read -r -p "Choice: " choice
case "$choice" in
  1) install_menu ;;
  2) uninstall_menu ;;
  3) exit 0 ;;
  *) echo "Invalid choice" >&2; exit 1 ;;
esac
