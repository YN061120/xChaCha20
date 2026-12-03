# tests_integration.py (Member 4 + everyone)
# Checks ChaCha20 and XChaCha20 against the official test vectors
# (RFC 8439 and the XChaCha20 draft, Appendix A.3.2), then tests the whole
# encrypt -> decrypt cycle on messages of many lengths.
import os
import unittest

from chacha20 import chacha20_block, chacha20_decrypt, chacha20_encrypt, chacha20_keystream
from data_utils import bytes_to_hex
from hchacha20 import derive_subkey
from xchacha20 import (
    decrypt_hex,
    encrypt_text,
    make_chacha_nonce,
    xchacha20_decrypt,
    xchacha20_encrypt,
    xchacha20_keystream,
    xchacha20_setup,
)


def H(*parts):
    return bytes.fromhex("".join(parts))


# ---- draft-irtf-cfrg-xchacha-03, Appendix A.3.2 (XChaCha20) ----
DRAFT_KEY = H("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
DRAFT_NONCE = H("404142434445464748494a4b4c4d4e4f5051525354555658")

DRAFT_PLAINTEXT = H(
    "5468652064686f6c65202870726f6e6f756e6365642022646f6c652229206973",
    "20616c736f206b6e6f776e2061732074686520417369617469632077696c6420",
    "646f672c2072656420646f672c20616e642077686973746c696e6720646f672e",
    "2049742069732061626f7574207468652073697a65206f662061204765726d61",
    "6e20736865706865726420627574206c6f6f6b73206d6f7265206c696b652061",
    "206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c",
    "757369766520616e6420736b696c6c6564206a756d70657220697320636c6173",
    "736966696564207769746820776f6c7665732c20636f796f7465732c206a6163",
    "6b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d6963",
    "2066616d696c792043616e696461652e",
)

DRAFT_KEYSTREAM_CTR0 = H(
    "1131ce9a2a20ae0d67c8935c7789fa1025c9e5bb720fb96f11354fb97af0bd9a",
    "adec0863ba60cac8582c48f86cdfc48edd46a48642c5de62ccf11c7b21bf337d",
    "29624b4b1b140ace53740e405b2168540fd7d630c1f536fecd722fc3cddba7f4",
    "cca98cf9e47e5e64d115450f9b125b54449ff76141ca620a1f9cfcab2a1a8a25",
    "5e766a5266b878846120ea64ad99aa479471e63befcbd37cd1c22a221fe46221",
    "5cf32c74895bf505863ccddd48f62916dc6521f1ec50a5ae08903aa259d9bf60",
    "7cd8026fba548604f1b6072d91bc91243a5b845f7fd171b02edc5a0a84cf28dd",
    "241146bc376e3f48df5e7fee1d11048c190a3d3deb0feb64b42d9c6fdeee290f",
    "a0e6ae2c26c0249ea8c181f7e2ffd100cbe5fd3c4f8271d62b15330cb8fdcf00",
    "b3df507ca8c924f7017b7e712d15a2eb",
)

DRAFT_CIPHERTEXT_CTR0 = H(
    "4559abba4e48c16102e8bb2c05e6947f50a786de162f9b0b7e592a9b53d0d4e9",
    "8d8d6410d540a1a6375b26d80dace4fab52384c731acbf16a5923c0c48d3575d",
    "4d0d2c673b666faa731061277701093a6bf7a158a8864292a41c48e3a9b4c0da",
    "ece0f8d98d0d7e05b37a307bbb66333164ec9e1b24ea0d6c3ffddcec4f68e744",
    "3056193a03c810e11344ca06d8ed8a2bfb1e8d48cfa6bc0eb4e2464b74814240",
    "7c9f431aee769960e15ba8b96890466ef2457599852385c661f752ce20f9da0c",
    "09ab6b19df74e76a95967446f8d0fd415e7bee2a12a114c20eb5292ae7a349ae",
    "577820d5520a1f3fb62a17ce6a7e68fa7c79111d8860920bc048ef43fe84486c",
    "cb87c25f0ae045f0cce1e7989a9aa220a28bdd4827e751a24a6d5c62d790a663",
    "93b93111c1a55dd7421a10184974c7c5",
)

DRAFT_KEYSTREAM_CTR1 = H(
    "29624b4b1b140ace53740e405b2168540fd7d630c1f536fecd722fc3cddba7f4",
    "cca98cf9e47e5e64d115450f9b125b54449ff76141ca620a1f9cfcab2a1a8a25",
    "5e766a5266b878846120ea64ad99aa479471e63befcbd37cd1c22a221fe46221",
    "5cf32c74895bf505863ccddd48f62916dc6521f1ec50a5ae08903aa259d9bf60",
    "7cd8026fba548604f1b6072d91bc91243a5b845f7fd171b02edc5a0a84cf28dd",
    "241146bc376e3f48df5e7fee1d11048c190a3d3deb0feb64b42d9c6fdeee290f",
    "a0e6ae2c26c0249ea8c181f7e2ffd100cbe5fd3c4f8271d62b15330cb8fdcf00",
    "b3df507ca8c924f7017b7e712d15a2eb5c50484451e54e1b4b995bd8fdd94597",
    "bb94d7af0b2c04df10ba0890899ed9293a0f55b8bafa999264035f1d4fbe7fe0",
    "aafa109a62372027e50e10cdfecca127",
)

DRAFT_CIPHERTEXT_CTR1 = H(
    "7d0a2e6b7f7c65a236542630294e063b7ab9b555a5d5149aa21e4ae1e4fbce87",
    "ecc8e08a8b5e350abe622b2ffa617b202cfad72032a3037e76ffdcdc4376ee05",
    "3a190d7e46ca1de04144850381b9cb29f051915386b8a710b8ac4d027b8b050f",
    "7cba5854e028d564e453b8a968824173fc16488b8970cac828f11ae53cabd201",
    "12f87107df24ee6183d2274fe4c8b1485534ef2c5fbc1ec24bfc3663efaa08bc",
    "047d29d25043532db8391a8a3d776bf4372a6955827ccb0cdd4af403a7ce4c63",
    "d595c75a43e045f0cce1f29c8b93bd65afc5974922f214a40b7c402cdb91ae73",
    "c0b63615cdad0480680f16515a7ace9d39236464328a37743ffc28f4ddb324f4",
    "d0f5bbdc270c65b1749a6efff1fbaa09536175ccd29fb9e6057b307320d31683",
    "8a9c71f70b5b5907a66f7ea49aadc409",
)

KEY = bytes(range(32))
NONCE24 = bytes(range(24))


# One 64-byte ChaCha20 block, checked against RFC 8439.
class TestChaCha20Block(unittest.TestCase):
    def test_rfc8439_2_3_2_block(self):
        key = bytes(range(32))
        nonce12 = H("000000090000004a00000000")
        expected = H(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e",
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
        )
        self.assertEqual(chacha20_block(key, 1, nonce12), expected)

    def test_block_is_64_bytes(self):
        self.assertEqual(len(chacha20_block(bytes(32), 0, bytes(12))), 64)

    def test_counter_changes_block(self):
        self.assertNotEqual(
            chacha20_block(bytes(32), 0, bytes(12)),
            chacha20_block(bytes(32), 1, bytes(12)),
        )

    def test_validation(self):
        with self.assertRaises(ValueError):
            chacha20_block(bytes(31), 0, bytes(12))
        with self.assertRaises(ValueError):
            chacha20_block(bytes(32), 0, bytes(24))
        with self.assertRaises(ValueError):
            chacha20_block(bytes(32), -1, bytes(12))
        with self.assertRaises(ValueError):
            chacha20_block(bytes(32), 2**32, bytes(12))
        with self.assertRaises(TypeError):
            chacha20_block(bytes(32), "0", bytes(12))
        with self.assertRaises(TypeError):
            chacha20_block("k" * 32, 0, bytes(12))


# XChaCha20 against the published vectors (counter 0 and 1, 304-byte message).
class TestXChaCha20PublishedVectors(unittest.TestCase):
    def test_plaintext_length_covers_partial_block(self):
        self.assertEqual(len(DRAFT_PLAINTEXT), 304)       # 4 * 64 + 48

    def test_setup_matches_construction(self):
        subkey, chacha_nonce = xchacha20_setup(DRAFT_KEY, DRAFT_NONCE)
        self.assertEqual(subkey, derive_subkey(DRAFT_KEY, DRAFT_NONCE))
        self.assertEqual(chacha_nonce, b"\x00\x00\x00\x00" + DRAFT_NONCE[16:])
        self.assertEqual(len(chacha_nonce), 12)

    def test_keystream_counter_0(self):
        self.assertEqual(
            xchacha20_keystream(DRAFT_KEY, DRAFT_NONCE, 304, counter=0),
            DRAFT_KEYSTREAM_CTR0,
        )

    def test_keystream_counter_1(self):
        self.assertEqual(
            xchacha20_keystream(DRAFT_KEY, DRAFT_NONCE, 304, counter=1),
            DRAFT_KEYSTREAM_CTR1,
        )

    def test_encrypt_counter_0(self):
        self.assertEqual(
            xchacha20_encrypt(DRAFT_KEY, DRAFT_NONCE, DRAFT_PLAINTEXT, counter=0),
            DRAFT_CIPHERTEXT_CTR0,
        )

    def test_encrypt_counter_1(self):
        self.assertEqual(
            xchacha20_encrypt(DRAFT_KEY, DRAFT_NONCE, DRAFT_PLAINTEXT, counter=1),
            DRAFT_CIPHERTEXT_CTR1,
        )

    def test_decrypt_published_ciphertext(self):
        self.assertEqual(
            xchacha20_decrypt(DRAFT_KEY, DRAFT_NONCE, DRAFT_CIPHERTEXT_CTR0, counter=0),
            DRAFT_PLAINTEXT,
        )
        self.assertEqual(
            xchacha20_decrypt(DRAFT_KEY, DRAFT_NONCE, DRAFT_CIPHERTEXT_CTR1, counter=1),
            DRAFT_PLAINTEXT,
        )

    def test_default_counter_is_zero(self):
        self.assertEqual(
            xchacha20_encrypt(DRAFT_KEY, DRAFT_NONCE, DRAFT_PLAINTEXT),
            DRAFT_CIPHERTEXT_CTR0,
        )


# Encrypt then decrypt gives back the original, for empty, short and long messages.
class TestRoundTrip(unittest.TestCase):
    def test_lengths_around_block_boundaries(self):
        for n in [0, 1, 2, 15, 16, 17, 31, 63, 64, 65, 100, 127, 128, 129, 191, 192, 193, 1000, 4096]:
            with self.subTest(length=n):
                message = bytes((i * 7 + 3) % 256 for i in range(n))
                ciphertext = xchacha20_encrypt(KEY, NONCE24, message)
                self.assertEqual(len(ciphertext), n)
                self.assertEqual(xchacha20_decrypt(KEY, NONCE24, ciphertext), message)
                if n >= 8:
                    self.assertNotEqual(ciphertext, message)

    def test_empty_message(self):
        self.assertEqual(xchacha20_encrypt(KEY, NONCE24, b""), b"")
        self.assertEqual(xchacha20_decrypt(KEY, NONCE24, b""), b"")

    def test_text_helpers(self):
        for text in ["", "a", "Hello XChaCha20!", "x" * 200, "مرحبا بالعالم", "héllo ✓ " * 20]:
            with self.subTest(text=text[:20]):
                hex_ct = encrypt_text(KEY, NONCE24, text)
                self.assertIsInstance(hex_ct, str)
                self.assertEqual(decrypt_hex(KEY, NONCE24, hex_ct), text)

    def test_decrypted_bytes_identical_to_original(self):
        message = os.urandom(777)
        key, nonce = os.urandom(32), os.urandom(24)
        self.assertEqual(
            xchacha20_decrypt(key, nonce, xchacha20_encrypt(key, nonce, message)),
            message,
        )

    def test_bytearray_plaintext_accepted(self):
        self.assertEqual(
            xchacha20_encrypt(KEY, NONCE24, bytearray(b"hello")),
            xchacha20_encrypt(KEY, NONCE24, b"hello"),
        )

    def test_plaintext_not_modified(self):
        message = bytearray(b"keep me")
        xchacha20_encrypt(KEY, NONCE24, message)
        self.assertEqual(message, bytearray(b"keep me"))


# Properties of the keystream, wrong key/nonce, and the no-authentication warning.
class TestKeystreamProperties(unittest.TestCase):
    def test_keystream_is_prefix_consistent(self):
        long_ks = xchacha20_keystream(KEY, NONCE24, 300)
        for n in (0, 1, 63, 64, 65, 200, 300):
            self.assertEqual(xchacha20_keystream(KEY, NONCE24, n), long_ks[:n])

    def test_counter_shifts_keystream_by_64_bytes(self):
        ks0 = xchacha20_keystream(KEY, NONCE24, 256, counter=0)
        ks2 = xchacha20_keystream(KEY, NONCE24, 128, counter=2)
        self.assertEqual(ks2, ks0[128:256])

    def test_ciphertext_is_plaintext_xor_keystream(self):
        message = b"The quick brown fox jumps over the lazy dog" * 5
        ks = xchacha20_keystream(KEY, NONCE24, len(message))
        expected = bytes(m ^ k for m, k in zip(message, ks))
        self.assertEqual(xchacha20_encrypt(KEY, NONCE24, message), expected)

    def test_different_nonce_different_ciphertext(self):
        message = b"same message"
        n2 = bytes(range(1, 25))
        self.assertNotEqual(
            xchacha20_encrypt(KEY, NONCE24, message), xchacha20_encrypt(KEY, n2, message)
        )

    def test_first_16_nonce_bytes_change_subkey(self):
        n2 = b"\xff" + NONCE24[1:]
        self.assertNotEqual(xchacha20_setup(KEY, NONCE24)[0], xchacha20_setup(KEY, n2)[0])

    def test_last_8_nonce_bytes_change_chacha_nonce_not_subkey(self):
        n2 = NONCE24[:16] + b"\xff" * 8
        s1, c1 = xchacha20_setup(KEY, NONCE24)
        s2, c2 = xchacha20_setup(KEY, n2)
        self.assertEqual(s1, s2)
        self.assertNotEqual(c1, c2)

    def test_wrong_key_does_not_decrypt(self):
        message = b"secret message to hide"
        ciphertext = xchacha20_encrypt(KEY, NONCE24, message)
        wrong = b"\x01" + KEY[1:]
        self.assertNotEqual(xchacha20_decrypt(wrong, NONCE24, ciphertext), message)

    def test_wrong_nonce_does_not_decrypt(self):
        message = b"secret message to hide"
        ciphertext = xchacha20_encrypt(KEY, NONCE24, message)
        self.assertNotEqual(xchacha20_decrypt(KEY, bytes(24), ciphertext), message)

    def test_no_authentication_bit_flip_is_malleable(self):
        # Documents the scope note: raw XChaCha20 has NO Poly1305, so a
        # flipped ciphertext bit silently flips the same plaintext bit.
        message = b"pay 100 dollars"
        ciphertext = bytearray(xchacha20_encrypt(KEY, NONCE24, message))
        ciphertext[4] ^= 0x01
        tampered = xchacha20_decrypt(KEY, NONCE24, bytes(ciphertext))
        self.assertEqual(tampered[:4], message[:4])
        self.assertEqual(tampered[4], message[4] ^ 0x01)
        self.assertEqual(tampered[5:], message[5:])


# Plain ChaCha20 (12-byte nonce) round trip.
class TestChaCha20Cipher(unittest.TestCase):
    def test_roundtrip_and_keystream_xor(self):
        nonce12 = bytes(12)
        message = bytes(range(200))
        ct = chacha20_encrypt(KEY, nonce12, message, counter=1)
        self.assertEqual(chacha20_decrypt(KEY, nonce12, ct, counter=1), message)
        ks = chacha20_keystream(KEY, nonce12, 200, counter=1)
        self.assertEqual(ct, bytes(m ^ k for m, k in zip(message, ks)))

    def test_rfc8439_2_4_2_style_first_block(self):
        # ChaCha20 keystream of block 1 (RFC 8439 2.3.2) == first 64 bytes of
        # chacha20_keystream(counter=1)
        nonce12 = H("000000090000004a00000000")
        self.assertEqual(
            chacha20_keystream(KEY, nonce12, 64, counter=1),
            chacha20_block(KEY, 1, nonce12),
        )


# Wrong key/nonce sizes, wrong types, counter overflow.
class TestValidation(unittest.TestCase):
    def test_bad_key_lengths(self):
        for bad in (b"", bytes(31), bytes(33), bytes(64)):
            with self.assertRaises(ValueError):
                xchacha20_encrypt(bad, NONCE24, b"x")

    def test_bad_nonce_lengths(self):
        for bad in (b"", bytes(12), bytes(16), bytes(23), bytes(25)):
            with self.assertRaises(ValueError):
                xchacha20_encrypt(KEY, bad, b"x")

    def test_bad_types(self):
        with self.assertRaises(TypeError):
            xchacha20_encrypt("k" * 32, NONCE24, b"x")
        with self.assertRaises(TypeError):
            xchacha20_encrypt(KEY, "n" * 24, b"x")
        with self.assertRaises(TypeError):
            xchacha20_encrypt(KEY, NONCE24, "plain str, not bytes")
        with self.assertRaises(TypeError):
            xchacha20_encrypt(KEY, NONCE24, b"x", counter="0")

    def test_make_chacha_nonce(self):
        self.assertEqual(make_chacha_nonce(NONCE24), bytes(4) + bytes(range(16, 24)))
        with self.assertRaises(ValueError):
            make_chacha_nonce(bytes(12))

    def test_counter_overflow_is_rejected(self):
        # 2 blocks needed but only 1 counter value left -> must refuse
        with self.assertRaises(ValueError):
            xchacha20_encrypt(KEY, NONCE24, bytes(65), counter=2**32 - 1)
        # exactly 1 block from the last counter value is fine
        self.assertEqual(len(xchacha20_encrypt(KEY, NONCE24, bytes(64), counter=2**32 - 1)), 64)

    def test_hex_output_format(self):
        ct = encrypt_text(KEY, NONCE24, "abc")
        self.assertEqual(len(ct), 6)
        self.assertEqual(ct, ct.lower())
        self.assertEqual(ct, bytes_to_hex(xchacha20_encrypt(KEY, NONCE24, b"abc")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
