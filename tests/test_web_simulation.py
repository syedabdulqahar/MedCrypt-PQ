import unittest

from web.server import simulate_compare, simulate_decrypt, simulate_encrypt


class WebSimulationTests(unittest.TestCase):
    def test_aes_encrypt_decrypt_simulation(self) -> None:
        text = "Patient ID: SYNTH-001\nHemoglobin: 13.8 g/dL"
        enc = simulate_encrypt({"scheme": "aes", "plaintext": text})
        dec = simulate_decrypt(enc)
        self.assertEqual(dec["plaintext"], text)
        self.assertEqual(enc["key_size_bits"], 256)

    def test_rsa_hybrid_encrypt_decrypt_simulation(self) -> None:
        text = "Synthetic medical report " * 20
        enc = simulate_encrypt({"scheme": "rsa_hybrid", "plaintext": text, "rsa_bits": 2048})
        dec = simulate_decrypt(enc)
        self.assertEqual(dec["plaintext"], text)
        self.assertEqual(enc["key_size_bits"], 2048)

    def test_pure_rsa_small_file_simulation_and_limit(self) -> None:
        small = "Small report"
        enc = simulate_encrypt({"scheme": "rsa_raw", "plaintext": small, "rsa_bits": 2048})
        dec = simulate_decrypt(enc)
        self.assertEqual(dec["plaintext"], small)

        with self.assertRaises(ValueError):
            simulate_encrypt({"scheme": "rsa_raw", "plaintext": "x" * 250, "rsa_bits": 2048})

    def test_compare_all_classical_schemes(self) -> None:
        result = simulate_compare({"plaintext": "Sample report " * 30, "rsa_bits": 2048})
        self.assertEqual(len(result["results"]), 4)
        self.assertTrue(all(item["verified"] for item in result["results"]))

    def test_ml_kem_encrypt_decrypt_simulation(self) -> None:
        text = "Synthetic medical report for ML-KEM-768"
        enc = simulate_encrypt({"scheme": "ml_kem", "plaintext": text, "ml_kem_variant": "ML-KEM-768"})
        dec = simulate_decrypt(enc)
        self.assertEqual(dec["plaintext"], text)
        self.assertEqual(enc["key_size_bits"], 192)


if __name__ == "__main__":
    unittest.main()
