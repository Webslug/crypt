#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ACTION_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/file-manager/actions"
ENCRYPT_DESKTOP="$ACTION_DIR/crypt-encrypt.desktop"
DECRYPT_DESKTOP="$ACTION_DIR/crypt-decrypt.desktop"
CRYPT="$DIR/crypt.sh"
DECRYPT="$DIR/decrypt.sh"
KEY="$DIR/enc.key"

write_actions() {
  mkdir -p "$ACTION_DIR"
  cat > "$ENCRYPT_DESKTOP" <<EOF
[Desktop Entry]
Type=Action
Name=Encrypt
Icon=document-encrypt
Profiles=encrypt;

[X-Action-Profile encrypt]
Name=Encrypt
Exec=$CRYPT %f $KEY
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
Exec=$DECRYPT %f $KEY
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
