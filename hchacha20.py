# hchacha20.py (Member 3)
# HChaCha20 turns the 32-byte key plus the first 16 bytes of the nonce
# into a new 32-byte "subkey". XChaCha20 then uses that subkey for encryption.

from data_utils import bytes_to_words, words_to_bytes
from rounds import chacha20_permute


# The 4 fixed numbers every ChaCha state starts with ("expand 32-byte k").
CONSTANTS = [
    0x61707865,
    0x3320646E,
    0x79622D32,
    0x6B206574,
]


# Key (32 bytes) + nonce (16 bytes) -> subkey (32 bytes).
def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    # Check the inputs first
    if not isinstance(key, bytes):
        raise TypeError("Key must be bytes")
    if not isinstance(nonce16, bytes):
        raise TypeError("Nonce must be bytes")
    if len(key) != 32:
        raise ValueError("Key must be exactly 32 bytes")
    if len(nonce16) != 16:
        raise ValueError("HChaCha20 nonce must be exactly 16 bytes")

    # State = 4 constants + 8 key words + 4 nonce words = 16 numbers
    state = CONSTANTS.copy() + bytes_to_words(key) + bytes_to_words(nonce16)

    # Run the 20 rounds (no "add the original state back" step here)
    chacha20_permute(state)

    # The subkey is the first 4 and the last 4 numbers of the result
    return words_to_bytes(state[0:4] + state[12:16])


# Takes the full 24-byte XChaCha20 nonce and uses only its first 16 bytes.
def derive_subkey(key: bytes, nonce24: bytes) -> bytes:
    if not isinstance(nonce24, bytes):
        raise TypeError("Nonce must be bytes")
    if len(nonce24) != 24:
        raise ValueError("XChaCha20 nonce must be exactly 24 bytes")

    return hchacha20(key, nonce24[:16])
