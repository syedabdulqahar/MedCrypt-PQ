"""Run the traditional AES, pure RSA, and RSA-hybrid file-encryption baseline."""

import argparse
import getpass
import json
import secrets
import sys
import time
from pathlib import Path

from Crypto.PublicKey import RSA

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from classical import aes, rsa

DEFAULT_INPUT = PROJECT_ROOT / "data" / "sample_report.txt"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "output"
SMALL_RSA_SLICE_BYTES = 128


def _timed_call(function, *args):
    started = time.perf_counter()
    result = function(*args)
    return result, time.perf_counter() - started


def _average_timed_call(iterations: int, function, *args):
    total = 0.0
    result = None
    for _ in range(iterations):
        result, elapsed = _timed_call(function, *args)
        total += elapsed
    return result, total / iterations


def run_baseline(
    input_path: Path,
    output_dir: Path,
    private_key_passphrase: bytes,
    iterations: int = 1,
) -> dict[str, float | int]:
    """Encrypt/decrypt the input with AES, pure RSA (small slice), and RSA+AES."""
    if not private_key_passphrase:
        raise ValueError("A non-empty RSA private-key passphrase is required")
    if iterations < 1:
        raise ValueError("iterations must be at least 1")

    input_path = input_path.resolve()
    output_dir = output_dir.resolve()
    if not input_path.is_file():
        raise FileNotFoundError(f"Input report not found: {input_path}")

    plaintext = input_path.read_bytes()
    if not plaintext:
        raise ValueError(f"Input report is empty: {input_path}")

    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Symmetric AES-256-GCM on full report
    aes_key, aes_keygen_seconds = _timed_call(aes.generate_key)
    aes_ciphertext, aes_encrypt_seconds = _average_timed_call(
        iterations, aes.encrypt_bytes, plaintext, aes_key
    )
    aes_recovered, aes_decrypt_seconds = _average_timed_call(
        iterations, aes.decrypt_bytes, aes_ciphertext, aes_key
    )
    if aes_recovered != plaintext:
        raise RuntimeError("AES decryption did not reproduce the input report")

    (output_dir / "aes_report.enc").write_bytes(aes_ciphertext)
    (output_dir / "aes_report_decrypted.txt").write_bytes(aes_recovered)

    # 2. Asymmetric RSA-2048 keypair generation
    (private_pem, public_pem), rsa_keygen_seconds = _timed_call(
        rsa.generate_keypair, rsa.RSA_KEY_SIZE_BITS, private_key_passphrase
    )
    private_key = RSA.import_key(private_pem, passphrase=private_key_passphrase)
    public_key = RSA.import_key(public_pem)

    # 2a. Pure RSA-OAEP on a small slice (<= max_raw_rsa_bytes)
    small_limit = rsa.max_raw_rsa_bytes(public_key)
    small_plaintext = plaintext[: min(len(plaintext), SMALL_RSA_SLICE_BYTES, small_limit)]
    rsa_raw_ciphertext, rsa_raw_encrypt_seconds = _average_timed_call(
        iterations, rsa.encrypt_small_bytes, small_plaintext, public_key
    )
    rsa_raw_recovered, rsa_raw_decrypt_seconds = _average_timed_call(
        iterations, rsa.decrypt_small_bytes, rsa_raw_ciphertext, private_key
    )
    if rsa_raw_recovered != small_plaintext:
        raise RuntimeError("Pure RSA decryption did not reproduce the small sample")

    (output_dir / "rsa_small_snippet.enc").write_bytes(rsa_raw_ciphertext)
    (output_dir / "rsa_small_snippet_decrypted.txt").write_bytes(rsa_raw_recovered)

    # 2b. Hybrid RSA-OAEP + AES-256-GCM on full report
    rsa_ciphertext, rsa_encrypt_seconds = _average_timed_call(
        iterations, rsa.encrypt_bytes, plaintext, public_key
    )
    rsa_recovered, rsa_decrypt_seconds = _average_timed_call(
        iterations, rsa.decrypt_bytes, rsa_ciphertext, private_key
    )
    if rsa_recovered != plaintext:
        raise RuntimeError("RSA+AES decryption did not reproduce the input report")

    (output_dir / "rsa_aes_report.enc").write_bytes(rsa_ciphertext)
    (output_dir / "rsa_aes_report_decrypted.txt").write_bytes(rsa_recovered)

    metrics: dict[str, float | int] = {
        "report_size_bytes": len(plaintext),
        "iterations": iterations,
        "aes_keygen_seconds": aes_keygen_seconds,
        "aes_encrypt_seconds": aes_encrypt_seconds,
        "aes_decrypt_seconds": aes_decrypt_seconds,
        "aes_key_size_bits": len(aes_key) * 8,
        "aes_key_size_bytes": len(aes_key),
        "aes_ciphertext_size_bytes": len(aes_ciphertext),
        "rsa_key_size_bits": public_key.size_in_bits(),
        "rsa_public_key_pem_bytes": len(public_pem),
        "rsa_private_key_pem_bytes": len(private_pem),
        "rsa_max_raw_payload_bytes": small_limit,
        "rsa_raw_input_bytes": len(small_plaintext),
        "rsa_raw_encrypt_seconds": rsa_raw_encrypt_seconds,
        "rsa_raw_decrypt_seconds": rsa_raw_decrypt_seconds,
        "rsa_raw_ciphertext_size_bytes": len(rsa_raw_ciphertext),
        "rsa_keygen_seconds": rsa_keygen_seconds,
        "rsa_encrypt_seconds": rsa_encrypt_seconds,
        "rsa_decrypt_seconds": rsa_decrypt_seconds,
        "rsa_ciphertext_size_bytes": len(rsa_ciphertext),
    }
    (output_dir / "baseline_metrics.json").write_text(
        json.dumps(metrics, indent=2), encoding="utf-8"
    )
    return metrics


def _resolve_passphrase(args: argparse.Namespace, parser: argparse.ArgumentParser) -> bytes:
    if args.demo:
        return secrets.token_urlsafe(24).encode("utf-8")

    passphrase = getpass.getpass("Temporary RSA private-key passphrase: ").encode("utf-8")
    if not passphrase:
        parser.error("A non-empty passphrase is required")
    confirmation = getpass.getpass("Confirm passphrase: ").encode("utf-8")
    if passphrase != confirmation:
        parser.error("Passphrases do not match")
    return passphrase


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark AES, pure RSA (small file), and RSA-OAEP + AES-GCM."
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument(
        "--iterations",
        type=int,
        default=1,
        help="Number of encrypt/decrypt runs to average for timing.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Use a temporary random passphrase instead of prompting interactively.",
    )
    args = parser.parse_args()

    passphrase = _resolve_passphrase(args, parser)

    try:
        metrics = run_baseline(
            args.input, args.output_dir, passphrase, iterations=args.iterations
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")

    print(f"\nInput report: {args.input}")
    print(f"Input size: {metrics['report_size_bytes']} bytes (iterations={metrics['iterations']})")

    print("\n1) AES-256-GCM (Symmetric)")
    print(f"  Key size:       {metrics['aes_key_size_bits']} bits ({metrics['aes_key_size_bytes']} bytes)")
    print(f"  Key generation: {metrics['aes_keygen_seconds'] * 1000:.3f} ms")
    print(f"  Encryption:     {metrics['aes_encrypt_seconds'] * 1000:.3f} ms")
    print(f"  Decryption:     {metrics['aes_decrypt_seconds'] * 1000:.3f} ms")
    print(f"  Encrypted size: {metrics['aes_ciphertext_size_bytes']} bytes")

    print("\n2) Pure RSA-OAEP (Small-file limit check)")
    print(f"  RSA key size:   {metrics['rsa_key_size_bits']} bits (max payload: {metrics['rsa_max_raw_payload_bytes']} bytes)")
    print(f"  Sample slice:   {metrics['rsa_raw_input_bytes']} bytes")
    print(f"  Encryption:     {metrics['rsa_raw_encrypt_seconds'] * 1000:.3f} ms")
    print(f"  Decryption:     {metrics['rsa_raw_decrypt_seconds'] * 1000:.3f} ms")
    print(f"  Encrypted size: {metrics['rsa_raw_ciphertext_size_bytes']} bytes")

    print("\n3) RSA-OAEP + AES-256-GCM (Hybrid / 'Old Lock')")
    print(f"  RSA key size:   {metrics['rsa_key_size_bits']} bits (pub PEM: {metrics['rsa_public_key_pem_bytes']} B, priv PEM: {metrics['rsa_private_key_pem_bytes']} B)")
    print(f"  Key generation: {metrics['rsa_keygen_seconds'] * 1000:.3f} ms")
    print(f"  Encryption:     {metrics['rsa_encrypt_seconds'] * 1000:.3f} ms")
    print(f"  Decryption:     {metrics['rsa_decrypt_seconds'] * 1000:.3f} ms")
    print(f"  Encrypted size: {metrics['rsa_ciphertext_size_bytes']} bytes")

    print("\nAll decrypted outputs match the original input.")
    print(f"Demo outputs & baseline_metrics.json saved in: {args.output_dir.resolve()}")


if __name__ == "__main__":
    main()
