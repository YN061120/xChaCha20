# xchacha20.py (Member 4)
# XChaCha20 = HChaCha20 + ChaCha20 glued together.
#
#   key (32 bytes) + nonce (24 bytes)
#     first 16 bytes of nonce  -> HChaCha20 -> subkey (32 bytes)
#     last 8 bytes of nonce    -> 4 zero bytes + these 8 = ChaCha20 nonce (12 bytes)
#   then ChaCha20(subkey, new nonce) makes the keystream and we XOR it with the data.

from chacha20 import chacha20_keystream, chacha20_xor
from data_utils import (
    bytes_to_hex,
    bytes_to_text,
    hex_to_bytes,
    text_to_bytes,
    validate_key_nonce,
)
from hchacha20 import derive_subkey


# Stops early if the key or nonce has the wrong type or length.
def _check_inputs(key, nonce24):
    if not isinstance(key, bytes):
        raise TypeError("Key must be bytes")
    if not isinstance(nonce24, bytes):
        raise TypeError("Nonce must be bytes")
    if not validate_key_nonce(key, nonce24):
        raise ValueError("Key must be 32 bytes and nonce must be 24 bytes")


# 24-byte nonce -> 12-byte ChaCha20 nonce (4 zero bytes + last 8 bytes).
def make_chacha_nonce(nonce24):
    if not isinstance(nonce24, bytes):
        raise TypeError("Nonce must be bytes")
    if len(nonce24) != 24:
        raise ValueError("XChaCha20 nonce must be exactly 24 bytes")
    return b"\x00" * 4 + nonce24[16:24]


# Returns the two values ChaCha20 needs: (subkey, 12-byte nonce).
def xchacha20_setup(key, nonce24):
    _check_inputs(key, nonce24)
    return derive_subkey(key, nonce24), make_chacha_nonce(nonce24)


# Returns `length` bytes of keystream (handy for showing in a demo).
def xchacha20_keystream(key, nonce24, length, counter=0):
    subkey, chacha_nonce = xchacha20_setup(key, nonce24)
    return chacha20_keystream(subkey, chacha_nonce, length, counter)


# Plaintext bytes -> ciphertext bytes.
def xchacha20_encrypt(key, nonce24, plaintext, counter=0):
    subkey, chacha_nonce = xchacha20_setup(key, nonce24)
    return chacha20_xor(subkey, chacha_nonce, plaintext, counter)


# Ciphertext bytes -> plaintext bytes (same XOR, so it calls encrypt).
def xchacha20_decrypt(key, nonce24, ciphertext, counter=0):
    return xchacha20_encrypt(key, nonce24, ciphertext, counter)


# Convenience: text in, hex string out.
def encrypt_text(key, nonce24, text, counter=0):
    ciphertext = xchacha20_encrypt(key, nonce24, text_to_bytes(text), counter)
    return bytes_to_hex(ciphertext)


# Convenience: hex string in, text out.
def decrypt_hex(key, nonce24, hex_ciphertext, counter=0):
    plaintext = xchacha20_decrypt(key, nonce24, hex_to_bytes(hex_ciphertext), counter)
    return bytes_to_text(plaintext)
