import json
import tempfile
import unittest
from pathlib import Path

from Crypto.PublicKey import RSA

from classical.aes import decrypt_bytes as aes_decrypt_bytes
from classical.aes import decrypt_file as aes_decrypt_file
from classical.aes import encrypt_bytes as aes_encrypt_bytes
from classical.aes import encrypt_file as aes_encrypt_file
from classical.aes import generate_key
from classical.rsa import decrypt_bytes as hybrid_decrypt_bytes
from classical.rsa import decrypt_small_bytes
from classical.rsa import encrypt_bytes as hybrid_encrypt_bytes
from classical.rsa import encrypt_small_bytes
from classical.rsa import generate_keypair
from classical.rsa import max_raw_rsa_bytes
from classical_encryption.run_baseline import DEFAULT_INPUT, run_baseline


class ClassicalCryptoTests(unittest.TestCase):
    def test_aes_gcm_round_trip_and_tamper_detection(self) -> None:
        key = generate_key()
        plaintext = b"synthetic medical report"
        encrypted = aes_encrypt_bytes(plaintext, key)

        self.assertEqual(aes_decrypt_bytes(encrypted, key), plaintext)

        tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
        with self.assertRaises(ValueError):
            aes_decrypt_bytes(tampered, key)

    def test_aes_file_round_trip(self) -> None:
        key = generate_key()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src = tmp_dir / "report.txt"
            enc = tmp_dir / "report.enc"
            dec = tmp_dir / "report.dec.txt"
            src.write_bytes(DEFAULT_INPUT.read_bytes())

            aes_encrypt_file(src, enc, key)
            aes_decrypt_file(enc, dec, key)
            self.assertEqual(dec.read_bytes(), src.read_bytes())

    def test_pure_rsa_small_file_and_size_limit(self) -> None:
        private_pem, public_pem = generate_keypair(2048, b"test-passphrase")
        private_key = RSA.import_key(private_pem, passphrase=b"test-passphrase")
        public_key = RSA.import_key(public_pem)

        small_data = b"Patient ID: SYNTH-001 | Hemoglobin: 13.8 g/dL"
        encrypted = encrypt_small_bytes(small_data, public_key)
        self.assertEqual(decrypt_small_bytes(encrypted, private_key), small_data)

        oversized = b"x" * (max_raw_rsa_bytes(public_key) + 1)
        with self.assertRaises(ValueError):
            encrypt_small_bytes(oversized, public_key)

    def test_rsa_aes_hybrid_round_trip(self) -> None:
        private_pem, public_pem = generate_keypair(2048, b"test-passphrase")
        key_pair = RSA.import_key(private_pem, passphrase=b"test-passphrase")
        public_key = RSA.import_key(public_pem)
        plaintext = b"synthetic report contents" * 100
        encrypted = hybrid_encrypt_bytes(plaintext, public_key)

        self.assertEqual(hybrid_decrypt_bytes(encrypted, key_pair), plaintext)

        tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
        with self.assertRaises(ValueError):
            hybrid_decrypt_bytes(tampered, key_pair)

    def test_rsa_hybrid_wrong_key_and_truncated_payload(self) -> None:
        _, pub_a = generate_keypair(2048, b"pass-a")
        priv_b, _ = generate_keypair(2048, b"pass-b")
        encrypted = hybrid_encrypt_bytes(b"secret report", RSA.import_key(pub_a))
        wrong_key = RSA.import_key(priv_b, passphrase=b"pass-b")

        with self.assertRaises(ValueError):
            hybrid_decrypt_bytes(encrypted, wrong_key)
        with self.assertRaises(ValueError):
            hybrid_decrypt_bytes(encrypted[:10], wrong_key)

    def test_run_baseline_on_sample_medical_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "output"
            metrics = run_baseline(DEFAULT_INPUT, out_dir, b"test-passphrase", iterations=2)

            original = DEFAULT_INPUT.read_bytes()
            self.assertEqual(metrics["report_size_bytes"], len(original))
            self.assertEqual(metrics["aes_key_size_bits"], 256)
            self.assertEqual(metrics["rsa_key_size_bits"], 2048)
            self.assertEqual((out_dir / "aes_report_decrypted.txt").read_bytes(), original)
            self.assertEqual((out_dir / "rsa_aes_report_decrypted.txt").read_bytes(), original)
            self.assertEqual(
                (out_dir / "rsa_small_snippet_decrypted.txt").read_bytes(),
                original[: metrics["rsa_raw_input_bytes"]],
            )
            saved_metrics = json.loads((out_dir / "baseline_metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(saved_metrics["report_size_bytes"], len(original))


if __name__ == "__main__":
    unittest.main()
