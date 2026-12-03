# tests_foundation.py (Member 1)
# Checks the data conversions (text, hex, bytes, words) and add32 / xor32 / rotl32.
import unittest

from bitwise import add32, rotl32, xor32
from data_utils import (
    bytes_to_hex,
    bytes_to_text,
    bytes_to_words,
    hex_to_bytes,
    text_to_bytes,
    validate_key_nonce,
    words_to_bytes,
)


# Conversions: text <-> bytes <-> hex <-> 32-bit words, and the key/nonce length check.
class TestDataUtils(unittest.TestCase):
    def test_text_bytes_roundtrip(self):
        for text in ["", "hello", "Hello, XChaCha20!", "مرحبا", "héllo ✓"]:
            self.assertEqual(bytes_to_text(text_to_bytes(text)), text)

    def test_text_to_bytes_is_utf8(self):
        self.assertEqual(text_to_bytes("A"), b"A")
        self.assertEqual(len(text_to_bytes("é")), 2)

    def test_hex_roundtrip(self):
        data = bytes(range(256))
        self.assertEqual(hex_to_bytes(bytes_to_hex(data)), data)
        self.assertEqual(bytes_to_hex(b"\x00\xffA"), "00ff41")
        self.assertEqual(bytes_to_hex(b""), "")

    def test_hex_type_errors(self):
        with self.assertRaises(TypeError):
            bytes_to_hex("not bytes")
        with self.assertRaises(TypeError):
            hex_to_bytes(b"not str")

    def test_bytes_to_words_little_endian(self):
        self.assertEqual(bytes_to_words(bytes([1, 0, 0, 0])), [1])
        self.assertEqual(bytes_to_words(bytes([0, 0, 0, 1])), [0x01000000])
        self.assertEqual(
            bytes_to_words(bytes.fromhex("0001020304050607")),
            [0x03020100, 0x07060504],
        )

    def test_bytes_to_words_rejects_bad_length(self):
        with self.assertRaises(ValueError):
            bytes_to_words(b"abcde")                      # 5 bytes is not a multiple of 4

    def test_words_to_bytes_little_endian(self):
        self.assertEqual(words_to_bytes([0x03020100]), bytes([0, 1, 2, 3]))

    def test_words_bytes_roundtrip(self):
        data = bytes(range(32))
        self.assertEqual(words_to_bytes(bytes_to_words(data)), data)
        self.assertEqual(len(bytes_to_words(data)), 8)

    def test_validate_key_nonce(self):
        self.assertTrue(validate_key_nonce(bytes(32), bytes(24)))
        self.assertFalse(validate_key_nonce(bytes(31), bytes(24)))
        self.assertFalse(validate_key_nonce(bytes(33), bytes(24)))
        self.assertFalse(validate_key_nonce(bytes(32), bytes(12)))
        self.assertFalse(validate_key_nonce(bytes(32), bytes(25)))
        self.assertFalse(validate_key_nonce("k" * 32, bytes(24)))
        self.assertFalse(validate_key_nonce(bytes(32), "n" * 24))


# The three 32-bit operations. The rotl32 example comes from RFC 8439.
class TestBitwise(unittest.TestCase):
    def test_add32_basic_and_wraparound(self):
        self.assertEqual(add32(1, 2), 3)
        self.assertEqual(add32(0xFFFFFFFF, 1), 0)
        self.assertEqual(add32(0xFFFFFFFF, 0xFFFFFFFF), 0xFFFFFFFE)

    def test_xor32(self):
        self.assertEqual(xor32(0xFFFFFFFF, 0xFFFFFFFF), 0)
        self.assertEqual(xor32(0x0F0F0F0F, 0xF0F0F0F0), 0xFFFFFFFF)
        self.assertEqual(xor32(0x12345678, 0), 0x12345678)

    def test_rotl32(self):
        # RFC 8439 section 2.1: 0x7998bfda <<< 7 = 0xcc5fed3c
        self.assertEqual(rotl32(0x7998BFDA, 7), 0xCC5FED3C)
        self.assertEqual(rotl32(0x80000000, 1), 0x00000001)
        self.assertEqual(rotl32(0x00000001, 16), 0x00010000)
        self.assertEqual(rotl32(0x12345678, 8), 0x34567812)
        self.assertEqual(rotl32(0xDEADBEEF, 12) & 0xFFFFFFFF, rotl32(0xDEADBEEF, 12))

    def test_rotl32_full_cycle(self):
        value = 0xA5A5F00F
        self.assertEqual(rotl32(rotl32(value, 16), 16), value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
