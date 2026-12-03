# tests_hchacha20.py (Member 3)
# Checks the subkey made by HChaCha20 against the official test vector,
# plus wrong-length and wrong-type inputs.
import unittest

from hchacha20 import derive_subkey, hchacha20


# All HChaCha20 checks: official vector, nonce handling, input errors.
class TestHChaCha20(unittest.TestCase):
    def test_published_hchacha20_vector(self):
        key = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f"
            "101112131415161718191a1b1c1d1e1f"
        )
        nonce16 = bytes.fromhex("000000090000004a0000000031415927")
        expected = bytes.fromhex(
            "82413b4227b27bfed30e42508a877d73"
            "a0f9e4d58a74a853c12ec41326d3ecdc"
        )
        self.assertEqual(hchacha20(key, nonce16), expected)

    def test_24_byte_nonce_wrapper(self):
        key = bytes(range(32))
        nonce24 = bytes.fromhex(
            "000000090000004a0000000031415927"
            "0000000000000000"
        )
        self.assertEqual(derive_subkey(key, nonce24), hchacha20(key, nonce24[:16]))
        self.assertEqual(len(derive_subkey(key, nonce24)), 32)

    def test_wrapper_ignores_last_8_nonce_bytes(self):
        key = bytes(range(32))
        n1 = bytes(16) + b"\x00" * 8
        n2 = bytes(16) + b"\xff" * 8
        self.assertEqual(derive_subkey(key, n1), derive_subkey(key, n2))

    def test_subkey_depends_on_key_and_nonce(self):
        base = hchacha20(bytes(32), bytes(16))
        self.assertNotEqual(base, hchacha20(b"\x01" + bytes(31), bytes(16)))
        self.assertNotEqual(base, hchacha20(bytes(32), b"\x01" + bytes(15)))

    def test_inputs_not_modified(self):
        key, nonce = bytes(range(32)), bytes(16)
        hchacha20(key, nonce)
        self.assertEqual(key, bytes(range(32)))
        self.assertEqual(nonce, bytes(16))

    def test_invalid_key_length(self):
        with self.assertRaises(ValueError):
            hchacha20(b"short", bytes(16))

    def test_invalid_nonce_length(self):
        with self.assertRaises(ValueError):
            hchacha20(bytes(32), bytes(15))

    def test_invalid_xchacha_nonce_length(self):
        with self.assertRaises(ValueError):
            derive_subkey(bytes(32), bytes(16))

    def test_type_errors(self):
        with self.assertRaises(TypeError):
            hchacha20("k" * 32, bytes(16))
        with self.assertRaises(TypeError):
            hchacha20(bytes(32), "n" * 16)
        with self.assertRaises(TypeError):
            derive_subkey(bytes(32), "n" * 24)


if __name__ == "__main__":
    unittest.main(verbosity=2)
