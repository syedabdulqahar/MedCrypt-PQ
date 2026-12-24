"""Local HTTP server for the interactive cryptography simulation UI."""

import argparse
import base64
import json
import secrets
import sys
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from Crypto.PublicKey import RSA

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from classical import aes, rsa
from post_quantum import ml_kem

INDEX_HTML = Path(__file__).resolve().parent / "index.html"
SAMPLE_REPORT = PROJECT_ROOT / "data" / "sample_report.txt"
REPORTS_DIR = PROJECT_ROOT / "data" / "reports"
BENCHMARK_OUTPUT_DIR = PROJECT_ROOT / "comparison" / "output"
DEFAULT_PORT = 8000


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 payload") from exc


def _hex_preview(data: bytes, limit: int = 64) -> str:
    snippet = data[:limit].hex(" ")
    return f"{snippet} ..." if len(data) > limit else snippet


def _timed(fn, *args):
    start = time.perf_counter()
    result = fn(*args)
    return result, (time.perf_counter() - start) * 1000.0


def simulate_encrypt(payload: dict) -> dict:
    """Encrypt plaintext using aes, rsa_raw, or rsa_hybrid and return visual artifacts."""
    scheme = payload.get("scheme", "rsa_hybrid")
    text = payload.get("plaintext", "")
    rsa_bits = int(payload.get("rsa_bits", 2048))
    if not text:
        raise ValueError("Plaintext cannot be empty")
    plaintext = text.encode("utf-8")

    if scheme == "aes":
        key, keygen_ms = _timed(aes.generate_key)
        ciphertext, encrypt_ms = _timed(aes.encrypt_bytes, plaintext, key)
        nonce = ciphertext[: aes.NONCE_SIZE_BYTES]
        tag = ciphertext[aes.NONCE_SIZE_BYTES : aes.NONCE_SIZE_BYTES + aes.TAG_SIZE_BYTES]
        return {
            "scheme": "aes",
            "scheme_label": "AES-256-GCM (Symmetric)",
            "plaintext_bytes": len(plaintext),
            "ciphertext_bytes": len(ciphertext),
            "overhead_bytes": len(ciphertext) - len(plaintext),
            "key_size_bits": len(key) * 8,
            "keygen_ms": round(keygen_ms, 4),
            "encrypt_ms": round(encrypt_ms, 4),
            "ciphertext_b64": _b64(ciphertext),
            "ciphertext_hex": _hex_preview(ciphertext),
            "key_b64": _b64(key),
            "nonce_hex": nonce.hex(),
            "tag_hex": tag.hex(),
            "steps": [
                f"Generated 256-bit (32-byte) AES key in {keygen_ms:.3f} ms.",
                f"Generated 96-bit (12-byte) random nonce: {nonce.hex()}.",
                f"Encrypted {len(plaintext)} bytes with AES-256-GCM in {encrypt_ms:.3f} ms.",
                f"Produced 16-byte authentication tag ({tag.hex()}) + {len(ciphertext)} total bytes.",
            ],
        }

    if scheme == "ml_kem":
        variant = payload.get("ml_kem_variant", ml_kem.DEFAULT_VARIANT)
        (ek, dk), keygen_ms = _timed(ml_kem.generate_keypair, variant)
        ciphertext, encrypt_ms = _timed(ml_kem.encrypt_bytes, plaintext, ek, variant)
        _, _, kem_len = ml_kem.HEADER.unpack(ciphertext[: ml_kem.HEADER.size])
        aes_payload = ciphertext[ml_kem.HEADER.size + kem_len :]
        nonce = aes_payload[: aes.NONCE_SIZE_BYTES]
        tag = aes_payload[aes.NONCE_SIZE_BYTES : aes.NONCE_SIZE_BYTES + aes.TAG_SIZE_BYTES]
        return {
            "scheme": "ml_kem",
            "ml_kem_variant": variant,
            "scheme_label": f"{variant} + AES-256-GCM (New Lock / Post-Quantum)",
            "plaintext_bytes": len(plaintext),
            "ciphertext_bytes": len(ciphertext),
            "overhead_bytes": len(ciphertext) - len(plaintext),
            "key_size_bits": ml_kem.security_bits(variant),
            "public_key_bytes": len(ek),
            "private_key_bytes": len(dk),
            "kem_ciphertext_bytes": kem_len,
            "keygen_ms": round(keygen_ms, 4),
            "encrypt_ms": round(encrypt_ms, 4),
            "ciphertext_b64": _b64(ciphertext),
            "ciphertext_hex": _hex_preview(ciphertext),
            "dk_b64": _b64(dk),
            "steps": [
                f"Generated {variant} key pair in {keygen_ms:.3f} ms (ek: {len(ek)} B, dk: {len(dk)} B).",
                f"Encapsulated 32-byte shared secret into {kem_len}-byte KEM ciphertext.",
                f"Encrypted {len(plaintext)} bytes with AES-256-GCM (nonce {nonce.hex()}, tag {tag.hex()}) in {encrypt_ms:.3f} ms total.",
                f"Quantum resistance: NIST FIPS 203 ({ml_kem.security_bits(variant)}-bit security).",
            ],
        }

    if scheme not in ("rsa_raw", "rsa_hybrid"):
        raise ValueError(f"Unknown scheme: {scheme}")

    passphrase = secrets.token_urlsafe(16).encode("utf-8")
    (private_pem, public_pem), keygen_ms = _timed(rsa.generate_keypair, rsa_bits, passphrase)
    public_key = RSA.import_key(public_pem)

    if scheme == "rsa_raw":
        limit = rsa.max_raw_rsa_bytes(public_key)
        ciphertext, encrypt_ms = _timed(rsa.encrypt_small_bytes, plaintext, public_key)
        return {
            "scheme": "rsa_raw",
            "scheme_label": f"Pure RSA-{rsa_bits} OAEP (Small File)",
            "plaintext_bytes": len(plaintext),
            "ciphertext_bytes": len(ciphertext),
            "overhead_bytes": len(ciphertext) - len(plaintext),
            "key_size_bits": rsa_bits,
            "max_raw_bytes": limit,
            "public_key_bytes": len(public_pem),
            "private_key_bytes": len(private_pem),
            "keygen_ms": round(keygen_ms, 4),
            "encrypt_ms": round(encrypt_ms, 4),
            "ciphertext_b64": _b64(ciphertext),
            "ciphertext_hex": _hex_preview(ciphertext),
            "public_pem": public_pem.decode("ascii"),
            "private_pem_b64": _b64(private_pem),
            "passphrase": passphrase.decode("ascii"),
            "steps": [
                f"Generated RSA-{rsa_bits} key pair in {keygen_ms:.3f} ms (max raw payload: {limit} bytes).",
                f"Encrypted {len(plaintext)} bytes directly with RSA-OAEP (SHA-256) in {encrypt_ms:.3f} ms.",
                f"Output size: {len(ciphertext)} bytes (fixed RSA modulus size).",
            ],
        }

    # Hybrid RSA-OAEP + AES-256-GCM
    ciphertext, encrypt_ms = _timed(rsa.encrypt_bytes, plaintext, public_key)
    wrapped_len = rsa.HEADER.unpack(ciphertext[: rsa.HEADER.size])[1]
    wrapped_key = ciphertext[rsa.HEADER.size : rsa.HEADER.size + wrapped_len]
    aes_payload = ciphertext[rsa.HEADER.size + wrapped_len :]
    nonce = aes_payload[: aes.NONCE_SIZE_BYTES]
    tag = aes_payload[aes.NONCE_SIZE_BYTES : aes.NONCE_SIZE_BYTES + aes.TAG_SIZE_BYTES]

    return {
        "scheme": "rsa_hybrid",
        "scheme_label": f"RSA-{rsa_bits} OAEP + AES-256-GCM (Old Lock Hybrid)",
        "plaintext_bytes": len(plaintext),
        "ciphertext_bytes": len(ciphertext),
        "overhead_bytes": len(ciphertext) - len(plaintext),
        "key_size_bits": rsa_bits,
        "public_key_bytes": len(public_pem),
        "private_key_bytes": len(private_pem),
        "wrapped_key_bytes": len(wrapped_key),
        "keygen_ms": round(keygen_ms, 4),
        "encrypt_ms": round(encrypt_ms, 4),
        "ciphertext_b64": _b64(ciphertext),
        "ciphertext_hex": _hex_preview(ciphertext),
        "wrapped_key_hex": _hex_preview(wrapped_key, 32),
        "nonce_hex": nonce.hex(),
        "tag_hex": tag.hex(),
        "public_pem": public_pem.decode("ascii"),
        "private_pem_b64": _b64(private_pem),
        "passphrase": passphrase.decode("ascii"),
        "steps": [
            f"Generated RSA-{rsa_bits} key pair in {keygen_ms:.3f} ms (pub {len(public_pem)} B, priv {len(private_pem)} B).",
            "Generated fresh 256-bit AES session key for the report.",
            f"Encrypted {len(plaintext)} bytes with AES-256-GCM (nonce {nonce.hex()}, tag {tag.hex()}).",
            f"Wrapped the 32-byte AES key using RSA-{rsa_bits} OAEP ({len(wrapped_key)} B) in {encrypt_ms:.3f} ms total.",
        ],
    }


def simulate_decrypt(payload: dict) -> dict:
    """Decrypt ciphertext produced by simulate_encrypt."""
    scheme = payload.get("scheme", "rsa_hybrid")
    ciphertext = _unb64(payload.get("ciphertext_b64", ""))

    if scheme == "aes":
        key = _unb64(payload.get("key_b64", ""))
        recovered, decrypt_ms = _timed(aes.decrypt_bytes, ciphertext, key)
        return {
            "scheme": scheme,
            "decrypt_ms": round(decrypt_ms, 4),
            "plaintext": recovered.decode("utf-8", errors="replace"),
            "plaintext_bytes": len(recovered),
            "steps": [
                "Verified 16-byte AES-GCM authentication tag.",
                f"Decrypted {len(ciphertext)} bytes back to {len(recovered)} bytes in {decrypt_ms:.3f} ms.",
            ],
        }

    if scheme == "ml_kem":
        dk = _unb64(payload.get("dk_b64", ""))
        recovered, decrypt_ms = _timed(ml_kem.decrypt_bytes, ciphertext, dk)
        return {
            "scheme": scheme,
            "decrypt_ms": round(decrypt_ms, 4),
            "plaintext": recovered.decode("utf-8", errors="replace"),
            "plaintext_bytes": len(recovered),
            "steps": [
                "Decapsulated 32-byte AES session key using ML-KEM private key.",
                "Verified AES-256-GCM authentication tag.",
                f"Decrypted payload back to {len(recovered)} bytes in {decrypt_ms:.3f} ms.",
            ],
        }

    private_pem = _unb64(payload.get("private_pem_b64", ""))
    passphrase = payload.get("passphrase", "").encode("ascii")
    private_key = RSA.import_key(private_pem, passphrase=passphrase)

    if scheme == "rsa_raw":
        recovered, decrypt_ms = _timed(rsa.decrypt_small_bytes, ciphertext, private_key)
        return {
            "scheme": scheme,
            "decrypt_ms": round(decrypt_ms, 4),
            "plaintext": recovered.decode("utf-8", errors="replace"),
            "plaintext_bytes": len(recovered),
            "steps": [
                f"Unlocked RSA-{private_key.size_in_bits()} private key.",
                f"Decrypted RSA-OAEP block in {decrypt_ms:.3f} ms.",
            ],
        }

    if scheme == "rsa_hybrid":
        recovered, decrypt_ms = _timed(rsa.decrypt_bytes, ciphertext, private_key)
        return {
            "scheme": scheme,
            "decrypt_ms": round(decrypt_ms, 4),
            "plaintext": recovered.decode("utf-8", errors="replace"),
            "plaintext_bytes": len(recovered),
            "steps": [
                f"Unwrapped 32-byte AES session key with RSA-{private_key.size_in_bits()} private key.",
                "Verified AES-256-GCM authentication tag.",
                f"Decrypted payload back to {len(recovered)} bytes in {decrypt_ms:.3f} ms.",
            ],
        }

    raise ValueError(f"Unknown scheme: {scheme}")


def simulate_compare(payload: dict) -> dict:
    """Run AES-256-GCM, Pure RSA-OAEP (on <=190B slice), and RSA+AES Hybrid side-by-side."""
    text = payload.get("plaintext", "")
    rsa_bits = int(payload.get("rsa_bits", 2048))
    if not text:
        raise ValueError("Plaintext cannot be empty")
    plaintext = text.encode("utf-8")

    # AES
    aes_key, aes_keygen_ms = _timed(aes.generate_key)
    aes_ct, aes_enc_ms = _timed(aes.encrypt_bytes, plaintext, aes_key)
    aes_pt, aes_dec_ms = _timed(aes.decrypt_bytes, aes_ct, aes_key)

    # RSA keypair
    passphrase = secrets.token_urlsafe(16).encode("utf-8")
    (priv_pem, pub_pem), rsa_keygen_ms = _timed(rsa.generate_keypair, rsa_bits, passphrase)
    priv_key = RSA.import_key(priv_pem, passphrase=passphrase)
    pub_key = RSA.import_key(pub_pem)

    # Pure RSA on slice if larger than limit
    limit = rsa.max_raw_rsa_bytes(pub_key)
    raw_slice = plaintext[: min(len(plaintext), limit)]
    raw_ct, raw_enc_ms = _timed(rsa.encrypt_small_bytes, raw_slice, pub_key)
    raw_pt, raw_dec_ms = _timed(rsa.decrypt_small_bytes, raw_ct, priv_key)

    # Hybrid RSA+AES on full plaintext
    hyb_ct, hyb_enc_ms = _timed(rsa.encrypt_bytes, plaintext, pub_key)
    hyb_pt, hyb_dec_ms = _timed(rsa.decrypt_bytes, hyb_ct, priv_key)

    # Hybrid ML-KEM + AES on full plaintext
    variant = payload.get("ml_kem_variant", ml_kem.DEFAULT_VARIANT)
    (ek, dk), pq_keygen_ms = _timed(ml_kem.generate_keypair, variant)
    pq_ct, pq_enc_ms = _timed(ml_kem.encrypt_bytes, plaintext, ek, variant)
    pq_pt, pq_dec_ms = _timed(ml_kem.decrypt_bytes, pq_ct, dk)

    return {
        "input_bytes": len(plaintext),
        "results": [
            {
                "name": "AES-256-GCM",
                "key_size_bits": 256,
                "tested_bytes": len(plaintext),
                "keygen_ms": round(aes_keygen_ms, 4),
                "encrypt_ms": round(aes_enc_ms, 4),
                "decrypt_ms": round(aes_dec_ms, 4),
                "ciphertext_bytes": len(aes_ct),
                "verified": aes_pt == plaintext,
                "note": "Fast symmetric lock; requires pre-shared key.",
            },
            {
                "name": f"Pure RSA-{rsa_bits} OAEP",
                "key_size_bits": rsa_bits,
                "tested_bytes": len(raw_slice),
                "keygen_ms": round(rsa_keygen_ms, 4),
                "encrypt_ms": round(raw_enc_ms, 4),
                "decrypt_ms": round(raw_dec_ms, 4),
                "ciphertext_bytes": len(raw_ct),
                "verified": raw_pt == raw_slice,
                "note": (
                    f"Truncated to {len(raw_slice)} B (max {limit} B); vulnerable to Shor's algorithm."
                    if len(plaintext) > limit
                    else f"Direct RSA (max {limit} B); vulnerable to Shor's algorithm."
                ),
            },
            {
                "name": f"RSA-{rsa_bits} + AES-256-GCM",
                "key_size_bits": rsa_bits,
                "tested_bytes": len(plaintext),
                "keygen_ms": round(rsa_keygen_ms, 4),
                "encrypt_ms": round(hyb_enc_ms, 4),
                "decrypt_ms": round(hyb_dec_ms, 4),
                "ciphertext_bytes": len(hyb_ct),
                "verified": hyb_pt == plaintext,
                "note": "Old Lock hybrid; RSA key exchange is quantum-vulnerable.",
            },
            {
                "name": f"{variant} + AES-256-GCM",
                "key_size_bits": ml_kem.security_bits(variant),
                "tested_bytes": len(plaintext),
                "keygen_ms": round(pq_keygen_ms, 4),
                "encrypt_ms": round(pq_enc_ms, 4),
                "decrypt_ms": round(pq_dec_ms, 4),
                "ciphertext_bytes": len(pq_ct),
                "verified": pq_pt == plaintext,
                "note": f"New Lock (NIST FIPS 203); quantum-safe, pub {len(ek)} B.",
            },
        ],
    }


MAX_JSON_BYTES = 5 * 1024 * 1024  # 5 MB limit for simulation requests


class SimulationHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the cryptography simulation UI and API."""

    def _send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > MAX_JSON_BYTES:
            raise ValueError(f"Request body exceeds {MAX_JSON_BYTES} byte limit")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/" or path == "/index.html":
            html = INDEX_HTML.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
        elif path == "/api/sample-report":
            text = SAMPLE_REPORT.read_text(encoding="utf-8")
            self._send_json(
                HTTPStatus.OK,
                {"filename": SAMPLE_REPORT.name, "plaintext": text, "bytes": len(text.encode("utf-8"))},
            )
        elif path == "/api/reports":
            files = [SAMPLE_REPORT.name]
            if REPORTS_DIR.is_dir():
                files.extend(sorted(p.name for p in REPORTS_DIR.glob("*.txt")))
            self._send_json(HTTPStatus.OK, {"reports": files})
        elif path == "/api/report":
            name = parse_qs(parsed.query).get("name", [""])[0]
            if not name or "/" in name or "\\" in name or ".." in name:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid report name"})
                return
            target = SAMPLE_REPORT if name == SAMPLE_REPORT.name else (REPORTS_DIR / name)
            if not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Report not found"})
                return
            text = target.read_text(encoding="utf-8")
            self._send_json(
                HTTPStatus.OK,
                {"filename": target.name, "plaintext": text, "bytes": len(text.encode("utf-8"))},
            )
        elif path == "/api/benchmark-summary":
            summary_file = BENCHMARK_OUTPUT_DIR / "benchmark_summary.json"
            if not summary_file.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Benchmark not generated yet"})
                return
            self._send_json(HTTPStatus.OK, json.loads(summary_file.read_text(encoding="utf-8")))
        elif path.startswith("/charts/"):
            chart_name = path[len("/charts/") :]
            if not chart_name or "/" in chart_name or "\\" in chart_name or ".." in chart_name or not chart_name.endswith(".png"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid chart name"})
                return
            chart_path = BENCHMARK_OUTPUT_DIR / chart_name
            if not chart_path.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Chart not found"})
                return
            img = chart_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(img)))
            self.end_headers()
            self.wfile.write(img)
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            payload = self._read_json()
            if path == "/api/encrypt":
                self._send_json(HTTPStatus.OK, simulate_encrypt(payload))
            elif path == "/api/decrypt":
                self._send_json(HTTPStatus.OK, simulate_decrypt(payload))
            elif path == "/api/compare":
                self._send_json(HTTPStatus.OK, simulate_compare(payload))
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        except (ValueError, json.JSONDecodeError) as error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except Exception as error:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(error)})

    def log_message(self, format: str, *args) -> None:
        return  # Keep terminal output clean


def run_server(host: str = "127.0.0.1", port: int = DEFAULT_PORT) -> None:
    server = ThreadingHTTPServer((host, port), SimulationHandler)
    print(f"Cryptography Simulation UI running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Cryptography Simulation Web UI.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    run_server(args.host, args.port)


if __name__ == "__main__":
    main()
