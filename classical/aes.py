"""AES-256-GCM file encryption helpers and command-line interface."""

import argparse
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY_SIZE_BYTES = 32
NONCE_SIZE_BYTES = 12
TAG_SIZE_BYTES = 16


def generate_key() -> bytes:
    """Generate a random AES-256 key."""
    return get_random_bytes(KEY_SIZE_BYTES)


def encrypt_bytes(plaintext: bytes, key: bytes) -> bytes:
    """Return nonce + authentication tag + AES-GCM ciphertext."""
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError("AES-256 keys must be exactly 32 bytes")

    cipher = AES.new(key, AES.MODE_GCM, nonce=get_random_bytes(NONCE_SIZE_BYTES))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce + tag + ciphertext


def decrypt_bytes(payload: bytes, key: bytes) -> bytes:
    """Decrypt and authenticate a payload produced by encrypt_bytes."""
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError("AES-256 keys must be exactly 32 bytes")
    if len(payload) < NONCE_SIZE_BYTES + TAG_SIZE_BYTES:
        raise ValueError("Encrypted data is truncated")

    nonce = payload[:NONCE_SIZE_BYTES]
    tag = payload[NONCE_SIZE_BYTES : NONCE_SIZE_BYTES + TAG_SIZE_BYTES]
    ciphertext = payload[NONCE_SIZE_BYTES + TAG_SIZE_BYTES :]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


def encrypt_file(input_path: Path, output_path: Path, key: bytes) -> None:
    """Encrypt a file with AES-256-GCM."""
    output_path.write_bytes(encrypt_bytes(input_path.read_bytes(), key))


def decrypt_file(input_path: Path, output_path: Path, key: bytes) -> None:
    """Decrypt and authenticate an AES-256-GCM file."""
    output_path.write_bytes(decrypt_bytes(input_path.read_bytes(), key))


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt files with AES-256-GCM.")
    commands = parser.add_subparsers(dest="command", required=True)

    key_parser = commands.add_parser("generate-key", help="Generate a random AES key.")
    key_parser.add_argument("key_file", type=Path)

    for name in ("encrypt", "decrypt"):
        command_parser = commands.add_parser(name)
        command_parser.add_argument("input_file", type=Path)
        command_parser.add_argument("output_file", type=Path)
        command_parser.add_argument("key_file", type=Path)

    args = parser.parse_args()
    try:
        if args.command == "generate-key":
            args.key_file.write_bytes(generate_key())
            print(f"AES-256 key saved to {args.key_file}")
        else:
            key = args.key_file.read_bytes()
            if args.command == "encrypt":
                encrypt_file(args.input_file, args.output_file, key)
            else:
                decrypt_file(args.input_file, args.output_file, key)
            print(f"Output saved to {args.output_file}")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()