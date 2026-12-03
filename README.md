<p align="center">
  <img src="crypt.jpg" alt="Crypt file encryption: a document protected by a padlock and key" width="880">
</p>

# Crypt

Encrypt and decrypt a file with ML-KEM-768 (key establishment) and AES-256-GCM.
Runs offline on low-end hardware. Needs Python 3.10 and pycryptodome.

## Files

- `crypt.py` ML-KEM-768 plus AES-256-GCM. All encrypt, decrypt, and keygen work goes through this file.
- `crypt.sh FILE KEYFILE` Linux encrypt: writes `FILE.enc` and removes the original.
- `decrypt.sh FILE.enc KEYFILE` Linux decrypt: restores the original name and removes the `.enc` file.
- `crypt.ps1 FILE KEYFILE` Windows PowerShell encrypt. Same behaviour as `crypt.sh`.
- `decrypt.ps1 FILE.enc KEYFILE` Windows PowerShell decrypt. Same behaviour as `decrypt.sh`.
- `genkey.sh` / `genkey.bat` create a random ML-KEM-768 `enc.key`. If the file exists, they ask before overwriting.
- `enc.key` 4096-byte key file (created on first encrypt if missing, or by genkey). Keep this private.
- `context_menu.sh` install or uninstall a PCManFM-Qt right-click menu.

## Usage

Linux:

    ./genkey.sh
    ./crypt.sh photo.jpg enc.key
    ./decrypt.sh photo.jpg.enc enc.key
    ./context_menu.sh

Windows (PowerShell):

    .\genkey.bat
    .\crypt.ps1 photo.jpg enc.key
    .\decrypt.ps1 photo.jpg.enc enc.key

The context menu calls the Linux scripts with this folder's `enc.key`. Encrypt shows on ordinary files. Decrypt shows on `*.enc`.

## Key

`enc.key` holds an ML-KEM-768 secret key, padded to 4096 bytes. Anyone with that file can decrypt. Copy it somewhere safe.
