"""Simple encrypted steganography tool for hiding files in MP4/WAV containers.

This script compresses input files/directories, encrypts the archive with a
password-derived AES-GCM key, and appends the payload to a carrier video/audio
file using an identifiable marker. Extraction reverses the process.
"""
from __future__ import annotations

import argparse
import getpass
import io
import os
from pathlib import Path
from typing import Iterable, List
import zipfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MARKER = b"STEGOv1"
SALT_SIZE = 16
NONCE_SIZE = 12
PBKDF2_ITERATIONS = 200_000


def _gather_paths(paths: Iterable[str]) -> List[Path]:
    collected: List[Path] = []
    for raw in paths:
        p = Path(raw).expanduser().resolve()
        if not p.exists():
            raise FileNotFoundError(f"Input path does not exist: {p}")
        collected.append(p)
    return collected


def _zip_items(items: List[Path]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in items:
            if item.is_dir():
                for sub in sorted(item.rglob("*")):
                    if sub.is_file():
                        zf.write(sub, sub.relative_to(item.parent))
            else:
                zf.write(item, arcname=item.name)
    return buffer.getvalue()


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_payload(archive_bytes: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_SIZE)
    key = _derive_key(password, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = aesgcm.encrypt(nonce, archive_bytes, None)
    return salt + nonce + ciphertext


def decrypt_payload(payload: bytes, password: str) -> bytes:
    if len(payload) < SALT_SIZE + NONCE_SIZE:
        raise ValueError("Payload is too small to contain salt and nonce")
    salt = payload[:SALT_SIZE]
    nonce = payload[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = payload[SALT_SIZE + NONCE_SIZE:]
    key = _derive_key(password, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)


def embed_payload(carrier: Path, output: Path, payload: bytes) -> None:
    carrier_bytes = carrier.read_bytes()
    if output.exists() and not output.is_file():
        raise ValueError("Output path must be a file")
    bundle = MARKER + len(payload).to_bytes(8, "big") + payload
    output.write_bytes(carrier_bytes + bundle)


def extract_payload(carrier: Path) -> bytes:
    data = carrier.read_bytes()
    marker_index = data.rfind(MARKER)
    if marker_index == -1:
        raise ValueError("No payload marker found in carrier")
    length_start = marker_index + len(MARKER)
    if length_start + 8 > len(data):
        raise ValueError("Carrier is missing payload length")
    length = int.from_bytes(data[length_start:length_start + 8], "big")
    payload_start = length_start + 8
    payload_end = payload_start + length
    if payload_end > len(data):
        raise ValueError("Payload length exceeds carrier size")
    return data[payload_start:payload_end]


def _prompt_password(args_password: str | None) -> str:
    if args_password:
        return args_password
    return getpass.getpass("Password: ")


def command_embed(args: argparse.Namespace) -> None:
    inputs = _gather_paths(args.inputs)
    archive = _zip_items(inputs)
    password = _prompt_password(args.password)
    encrypted = encrypt_payload(archive, password)
    embed_payload(Path(args.carrier), Path(args.output), encrypted)
    print(f"Embedded {len(archive)} bytes of compressed data into {args.output}")


def command_extract(args: argparse.Namespace) -> None:
    password = _prompt_password(args.password)
    payload = extract_payload(Path(args.carrier))
    archive = decrypt_payload(payload, password)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        zf.extractall(output_dir)
    print(f"Extracted archive to {output_dir.resolve()}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Encrypt and hide files inside MP4/WAV containers using append-only steganography.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    embed_parser = subparsers.add_parser("embed", help="Encrypt and embed files into a carrier")
    embed_parser.add_argument("carrier", help="Path to an existing MP4/WAV file to use as the carrier")
    embed_parser.add_argument("output", help="Path for the output carrier with hidden data")
    embed_parser.add_argument("inputs", nargs="+", help="Files or directories to embed")
    embed_parser.add_argument("--password", help="Password for encryption (omit to prompt)")
    embed_parser.set_defaults(func=command_embed)

    extract_parser = subparsers.add_parser("extract", help="Extract and decrypt payload from a carrier")
    extract_parser.add_argument("carrier", help="Carrier file with embedded data")
    extract_parser.add_argument("output_dir", help="Directory to extract decrypted files into")
    extract_parser.add_argument("--password", help="Password for decryption (omit to prompt)")
    extract_parser.set_defaults(func=command_extract)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
