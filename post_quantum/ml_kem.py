"""ML-KEM (NIST FIPS 203) + AES-256-GCM hybrid file encryption."""

import argparse
import struct
from pathlib import Path

from kyber_py.ml_kem import ML_KEM_1024, ML_KEM_512, ML_KEM_768

from classical import aes

MAGIC = b"MLK1"
HEADER = struct.Struct(">4sBH")
DEFAULT_VARIANT = "ML-KEM-768"

VARIANTS = {
    "ML-KEM-512": (1, ML_KEM_512, 128),
    "ML-KEM-768": (2, ML_KEM_768, 192),
    "ML-KEM-1024": (3, ML_KEM_1024, 256),
}
ID_TO_VARIANT = {vid: (name, impl) for name, (vid, impl, _) in VARIANTS.items()}


def _get_kem(variant: str):
    if variant not in VARIANTS:
        raise ValueError(f"Unsupported ML-KEM variant: {variant}")
    return VARIANTS[variant]


def security_bits(variant: str = DEFAULT_VARIANT) -> int:
    """Return classical-equivalent security strength in bits (128, 192, or 256)."""
    return _get_kem(variant)[2]


def generate_keypair(variant: str = DEFAULT_VARIANT) -> tuple[bytes, bytes]:
    """Generate an ML-KEM (encapsulation_key, decapsulation_key) pair."""
    _, kem, _ = _get_kem(variant)
    return kem.keygen()


def encrypt_bytes(
    plaintext: bytes,
    encapsulation_key: bytes,
    variant: str = DEFAULT_VARIANT,
) -> bytes:
    """Encapsulate an AES-256 key with ML-KEM and encrypt plaintext with AES-256-GCM."""
    vid, kem, _ = _get_kem(variant)
    shared_secret, kem_ciphertext = kem.encaps(encapsulation_key)
    aes_payload = aes.encrypt_bytes(plaintext, shared_secret)
    return HEADER.pack(MAGIC, vid, len(kem_ciphertext)) + kem_ciphertext + aes_payload


def decrypt_bytes(envelope: bytes, decapsulation_key: bytes) -> bytes:
    """Decapsulate the AES-256 key with ML-KEM and decrypt AES-256-GCM payload."""
    if len(envelope) < HEADER.size:
        raise ValueError("Encrypted file is truncated")

    magic, vid, kem_len = HEADER.unpack(envelope[: HEADER.size])
    if magic != MAGIC:
        raise ValueError("Unrecognized ML-KEM encrypted file format")
    if vid not in ID_TO_VARIANT:
        raise ValueError(f"Unsupported ML-KEM variant id: {vid}")

    _, kem = ID_TO_VARIANT[vid]
    end = HEADER.size + kem_len
    if kem_len == 0 or len(envelope) < end + aes.NONCE_SIZE_BYTES + aes.TAG_SIZE_BYTES:
        raise ValueError("Encrypted file is truncated")

    kem_ciphertext = envelope[HEADER.size : end]
    aes_payload = envelope[end:]
    shared_secret = kem.decaps(decapsulation_key, kem_ciphertext)
    return aes.decrypt_bytes(aes_payload, shared_secret)


def main() -> None:
    parser = argparse.ArgumentParser(description="ML-KEM + AES-256-GCM hybrid encryption.")
    commands = parser.add_subparsers(dest="command", required=True)

    gen = commands.add_parser("generate-keys", help="Generate ML-KEM key pair.")
    gen.add_argument("--public-key", required=True, type=Path)
    gen.add_argument("--private-key", required=True, type=Path)
    gen.add_argument("--variant", choices=tuple(VARIANTS), default=DEFAULT_VARIANT)

    enc = commands.add_parser("encrypt", help="Encrypt a file.")
    enc.add_argument("input_file", type=Path)
    enc.add_argument("output_file", type=Path)
    enc.add_argument("--public-key", required=True, type=Path)
    enc.add_argument("--variant", choices=tuple(VARIANTS), default=DEFAULT_VARIANT)

    dec = commands.add_parser("decrypt", help="Decrypt a file.")
    dec.add_argument("input_file", type=Path)
    dec.add_argument("output_file", type=Path)
    dec.add_argument("--private-key", required=True, type=Path)

    args = parser.parse_args()
    try:
        if args.command == "generate-keys":
            ek, dk = generate_keypair(args.variant)
            args.public_key.write_bytes(ek)
            args.private_key.write_bytes(dk)
            print(f"{args.variant} keys saved to {args.public_key} and {args.private_key}")
        elif args.command == "encrypt":
            ek = args.public_key.read_bytes()
            ct = encrypt_bytes(args.input_file.read_bytes(), ek, args.variant)
            args.output_file.write_bytes(ct)
            print(f"Encrypted file saved to {args.output_file}")
        else:
            dk = args.private_key.read_bytes()
            pt = decrypt_bytes(args.input_file.read_bytes(), dk)
            args.output_file.write_bytes(pt)
            print(f"Decrypted file saved to {args.output_file}")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
