import unittest

from classical_encryption.run_baseline import DEFAULT_INPUT
from post_quantum.ml_kem import VARIANTS, decrypt_bytes, encrypt_bytes, generate_keypair


class PostQuantumCryptoTests(unittest.TestCase):
    def test_ml_kem_hybrid_round_trip_all_variants(self) -> None:
        plaintext = DEFAULT_INPUT.read_bytes()
        for variant in VARIANTS:
            ek, dk = generate_keypair(variant)
            encrypted = encrypt_bytes(plaintext, ek, variant)
            self.assertEqual(decrypt_bytes(encrypted, dk), plaintext)

    def test_ml_kem_tamper_detection(self) -> None:
        ek, dk = generate_keypair("ML-KEM-768")
        encrypted = encrypt_bytes(b"synthetic medical report", ek, "ML-KEM-768")
        tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
        with self.assertRaises(ValueError):
            decrypt_bytes(tampered, dk)

    def test_ml_kem_wrong_key_and_truncated_payload(self) -> None:
        ek_a, _ = generate_keypair("ML-KEM-768")
        _, dk_b = generate_keypair("ML-KEM-768")
        encrypted = encrypt_bytes(b"secret report", ek_a, "ML-KEM-768")

        with self.assertRaises(ValueError):
            decrypt_bytes(encrypted, dk_b)
        with self.assertRaises(ValueError):
            decrypt_bytes(b"BAD!", dk_b)
        with self.assertRaises(ValueError):
            decrypt_bytes(encrypted[:20], dk_b)


if __name__ == "__main__":
    unittest.main()
