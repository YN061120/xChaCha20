# tests_crosscheck.py (optional)
# Compares our code with other well-known libraries on random inputs.
# Skipped automatically if the libraries are not installed:
#     pip install pycryptodome cryptography
import random
import unittest

from chacha20 import chacha20_xor
from xchacha20 import xchacha20_encrypt

try:
    from Crypto.Cipher import ChaCha20 as PyCryptoChaCha20   # pycryptodome
except ImportError:                                           # pragma: no cover
    PyCryptoChaCha20 = None

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
except ImportError:                                           # pragma: no cover
    Cipher = None


def _rand_bytes(rng, n):
    return bytes(rng.getrandbits(8) for _ in range(n))


@unittest.skipIf(PyCryptoChaCha20 is None, "pycryptodome not installed")
# XChaCha20 compared with pycryptodome.
class TestAgainstPyCryptodome(unittest.TestCase):
    def test_xchacha20_random_inputs(self):
        rng = random.Random(1234)
        for length in [0, 1, 17, 63, 64, 65, 127, 128, 129, 500, 1500]:
            key, nonce = _rand_bytes(rng, 32), _rand_bytes(rng, 24)
            message = _rand_bytes(rng, length)
            reference = PyCryptoChaCha20.new(key=key, nonce=nonce).encrypt(message)
            with self.subTest(length=length):
                self.assertEqual(xchacha20_encrypt(key, nonce, message), reference)

    def test_xchacha20_nonzero_counter(self):
        rng = random.Random(99)
        key, nonce = _rand_bytes(rng, 32), _rand_bytes(rng, 24)
        message = _rand_bytes(rng, 300)
        cipher = PyCryptoChaCha20.new(key=key, nonce=nonce)
        cipher.seek(5 * 64)
        self.assertEqual(
            xchacha20_encrypt(key, nonce, message, counter=5), cipher.encrypt(message)
        )


@unittest.skipIf(Cipher is None, "cryptography not installed")
# ChaCha20 compared with the 'cryptography' library.
class TestAgainstCryptographyLib(unittest.TestCase):
    def test_chacha20_random_inputs(self):
        rng = random.Random(777)
        for length in [0, 1, 63, 64, 65, 200, 1025]:
            key, nonce12 = _rand_bytes(rng, 32), _rand_bytes(rng, 12)
            counter = rng.randrange(0, 1000)
            message = _rand_bytes(rng, length)
            # this library takes a 16-byte value: 4-byte LE counter + 12-byte nonce
            full_nonce = counter.to_bytes(4, "little") + nonce12
            encryptor = Cipher(algorithms.ChaCha20(key, full_nonce), mode=None).encryptor()
            reference = encryptor.update(message) + encryptor.finalize()
            with self.subTest(length=length):
                self.assertEqual(chacha20_xor(key, nonce12, message, counter), reference)


if __name__ == "__main__":
    unittest.main(verbosity=2)
