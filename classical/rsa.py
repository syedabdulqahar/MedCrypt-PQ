"""RSA-OAEP + AES-256-GCM hybrid file encryption."""

import argparse
import getpass
import struct
from pathlib import Path

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from . import aes

MAGIC = b"RSA1"
HEADER = struct.Struct(">4sH")
RSA_KEY_SIZE_BITS = 2048


def generate_keypair(bits: int, passphrase: bytes) -> tuple[bytes, bytes]:
    if bits < 2048:
        raise ValueError("RSA keys must be at least 2048 bits")
    key = RSA.generate(bits)
    private_pem = key.export_key(
        passphrase=passphrase,
        pkcs=8,
        protection="scryptAndAES128-CBC",
    )
    public_pem = key.public_key().export_key()
    return private_pem, public_pem


def max_raw_rsa_bytes(key: RSA.RsaKey) -> int:
    """Return the maximum plaintext size in bytes for direct RSA-OAEP (SHA-256)."""
    return key.size_in_bytes() - 2 * SHA256.digest_size - 2


def encrypt_small_bytes(plaintext: bytes, public_key: RSA.RsaKey) -> bytes:
    """Encrypt a small payload directly with RSA-OAEP (SHA-256)."""
    limit = max_raw_rsa_bytes(public_key)
    if len(plaintext) > limit:
        raise ValueError(
            f"Plaintext ({len(plaintext)} bytes) exceeds RSA-OAEP limit of {limit} bytes; "
            "use hybrid RSA+AES encryption for larger files"
        )
    return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(plaintext)


def decrypt_small_bytes(ciphertext: bytes, private_key: RSA.RsaKey) -> bytes:
    """Decrypt a payload produced by encrypt_small_bytes."""
    return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(ciphertext)


def encrypt_bytes(plaintext: bytes, public_key: RSA.RsaKey) -> bytes:
    aes_key = aes.generate_key()
    aes_payload = aes.encrypt_bytes(plaintext, aes_key)
    wrapped_key = PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(aes_key)

    return HEADER.pack(MAGIC, len(wrapped_key)) + wrapped_key + aes_payload


def decrypt_bytes(envelope: bytes, private_key: RSA.RsaKey) -> bytes:
    if len(envelope) < HEADER.size:
        raise ValueError("Encrypted file is truncated")

    magic, wrapped_len = HEADER.unpack(envelope[:HEADER.size])
    if magic != MAGIC:
        raise ValueError("Unrecognized encrypted file format")

    end = HEADER.size + wrapped_len
    if wrapped_len == 0 or len(envelope) < end + aes.NONCE_SIZE_BYTES + aes.TAG_SIZE_BYTES:
        raise ValueError("Encrypted file is truncated")

    wrapped_key = envelope[HEADER.size:end]
    aes_payload = envelope[end:]

    aes_key = PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(wrapped_key)
    return aes.decrypt_bytes(aes_payload, aes_key)


def main() -> None:
    parser = argparse.ArgumentParser(description="RSA-OAEP + AES-256-GCM file encryption.")
    commands = parser.add_subparsers(dest="command", required=True)

    gen = commands.add_parser("generate-keys", help="Create an RSA key pair.")
    gen.add_argument("--private-key", required=True, type=Path)
    gen.add_argument("--public-key", required=True, type=Path)
    gen.add_argument("--bits", type=int, default=RSA_KEY_SIZE_BITS)

    enc = commands.add_parser("encrypt", help="Encrypt a file.")
    enc.add_argument("input_file", type=Path)
    enc.add_argument("output_file", type=Path)
    enc.add_argument("--public-key", required=True, type=Path)
    enc.add_argument("--mode", choices=("hybrid", "raw"), default="hybrid")

    dec = commands.add_parser("decrypt", help="Decrypt a file.")
    dec.add_argument("input_file", type=Path)
    dec.add_argument("output_file", type=Path)
    dec.add_argument("--private-key", required=True, type=Path)
    dec.add_argument("--mode", choices=("hybrid", "raw"), default="hybrid")

    args = parser.parse_args()
    try:
        if args.command == "generate-keys":
            passphrase = getpass.getpass("Private-key passphrase: ").encode("utf-8")
            if not passphrase:
                parser.error("A non-empty passphrase is required")
            if passphrase != getpass.getpass("Confirm passphrase: ").encode("utf-8"):
                parser.error("Passphrases do not match")
            private_pem, public_pem = generate_keypair(args.bits, passphrase)
            args.private_key.write_bytes(private_pem)
            args.public_key.write_bytes(public_pem)
            print(f"RSA keys saved to {args.private_key} and {args.public_key}")

        elif args.command == "encrypt":
            public_key = RSA.import_key(args.public_key.read_bytes())
            if public_key.has_private():
                public_key = public_key.public_key()
            data = args.input_file.read_bytes()
            encrypt_fn = encrypt_small_bytes if args.mode == "raw" else encrypt_bytes
            args.output_file.write_bytes(encrypt_fn(data, public_key))
            print(f"Encrypted file saved to {args.output_file}")

        else:
            passphrase = getpass.getpass("Private-key passphrase: ").encode("utf-8")
            private_key = RSA.import_key(args.private_key.read_bytes(), passphrase=passphrase)
            if not private_key.has_private():
                raise ValueError("The key file does not contain a private key")
            data = args.input_file.read_bytes()
            decrypt_fn = decrypt_small_bytes if args.mode == "raw" else decrypt_bytes
            args.output_file.write_bytes(decrypt_fn(data, private_key))
            print(f"Decrypted file saved to {args.output_file}")

    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()