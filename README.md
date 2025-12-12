# Encrypted media steganography helper

`stegopy.py` lets you compress multiple files or folders, encrypt them with a
password-derived AES-GCM key, and append the encrypted payload to a carrier
video/audio file (e.g., `.mp4`, `.mov`, `.wav`). You can later decrypt and
extract the hidden data with the same password.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Embed files into a carrier:

```bash
python stegopy.py embed carrier.mp4 secret_carrier.mp4 my_file.txt some_folder
```

Extract the payload back out:

```bash
python stegopy.py extract secret_carrier.mp4 restored_items/
```

Omit `--password` to be prompted securely at runtime.

## How it works

1. Input files/folders are zipped with preserved relative paths.
2. The archive is encrypted with AES-GCM using a PBKDF2-derived key that includes
   a random salt and nonce (ensuring non-repeating ciphertext).
3. The encrypted payload is appended to the carrier with a small marker so
   playback remains intact while enabling fast retrieval.
