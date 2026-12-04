<p align="center">
  <img src="crypt.jpg" alt="Crypt file encryption: a document protected by a padlock and key" width="880">
</p>

# Crypt

A lightweight file encrypter and decrypter. It uses ML-KEM-768 (key establishment) and AES-256-GCM.
Runs offline on low-end hardware.

## Download

    # DOWNLOAD THE PROJECT

    git clone https://github.com/Webslug/crypt.git

    # ENTER THE FOLDER

    cd crypt

## Your key, your responsibility

**ANYONE WHO HAS `enc.key` CAN DECRYPT YOUR FILES. MOVE IT OUT OF THIS FOLDER AND KEEP IT SOMEWHERE SAFE, SUCH AS A USB STICK, THEN SET ITS PATH IN `crypt.cfg`.**

**IF YOU LOSE `enc.key`, OR OVERWRITE IT, EVERY FILE ENCRYPTED WITH IT IS GONE FOR GOOD. THERE IS NO RECOVERY. KEEP A BACKUP.**

You are responsible for your key and your data.

## Requirements

- Python 3.10 or newer.
- The `Cryptodome` module, from one of these:

Linux (Debian, Ubuntu, Lubuntu):

    # INSTALL

    sudo apt install python3-pycryptodome

Any system with pip:

    # INSTALL
    # Note: the package is pycryptodomex, not pycryptodome

    python3 -m pip install --user -r requirements.txt

Windows:

    # INSTALL

    py -3 -m pip install -r requirements.txt

## Files

- `crypt.py` ML-KEM-768 plus AES-256-GCM. All encrypt, decrypt, and keygen work goes through this file.
- `crypt.cfg` settings: where the key is, and whether to delete the original after encryption.
- `crypt.sh FILE [KEYFILE]` Linux encrypt: writes `FILE.enc`.
- `decrypt.sh FILE.enc [KEYFILE]` Linux decrypt: restores the original name and removes the `.enc` file.
- `crypt.ps1 FILE [KEYFILE]` Windows PowerShell encrypt. Same behaviour as `crypt.sh`.
- `decrypt.ps1 FILE.enc [KEYFILE]` Windows PowerShell decrypt. Same behaviour as `decrypt.sh`.
- `genkey.sh` / `genkey.bat` create a random key. If the key exists, they warn and ask before overwriting.
- `enc.key` 4096-byte key file, created by genkey.
- `context_menu.sh` install or uninstall a PCManFM-Qt right-click menu.
- `requirements.txt` Python dependency for pip.

`KEYFILE` is optional. Without it, the key set in `crypt.cfg` is used.

## Settings (crypt.cfg)

    key_file=enc.key
    delete_after_encryption=1

- `key_file` path to the key. A relative path is relative to the Crypt folder. Examples: `/media/kim/USB/enc.key`, `E:\enc.key`.
- `delete_after_encryption` `1` deletes the original after encryption. `0` keeps it, so you can remove it yourself with a secure delete tool that overwrites the file first.

## Usage

Linux:

    # CREATE A KEY

    ./genkey.sh

    # ENCRYPT (KEY FROM crypt.cfg)

    ./crypt.sh photo.jpg

    # DECRYPT (KEY FROM crypt.cfg)

    ./decrypt.sh photo.jpg.enc

    # ENCRYPT WITH A DIFFERENT KEY

    ./crypt.sh photo.jpg /media/kim/USB/enc.key

    # RIGHT-CLICK MENU (INSTALL OR UNINSTALL)

    ./context_menu.sh

Windows (PowerShell):

    # CREATE A KEY

    .\genkey.bat

    # ENCRYPT

    .\crypt.ps1 photo.jpg

    # DECRYPT

    .\decrypt.ps1 photo.jpg.enc

If Windows refuses to run the scripts because of the execution policy, run them like this:

    # ENCRYPT WITHOUT CHANGING THE EXECUTION POLICY

    powershell -ExecutionPolicy Bypass -File .\crypt.ps1 photo.jpg

The context menu calls the Linux scripts and uses the key set in `crypt.cfg`. Encrypt shows on ordinary files. Decrypt shows on `*.enc`.

## Notes

- Encrypt never creates a key. If the key file is not found, it stops with an error. Run genkey first.
- With `delete_after_encryption=1` the original is deleted, not wiped. Its contents can remain on the disk and may be recoverable, especially on SSDs.
- The whole file is processed in memory. Allow about three times the file size in free RAM (a 1 GB file needs about 3 GB).
- Encrypted and decrypted files keep the permissions of the original.
