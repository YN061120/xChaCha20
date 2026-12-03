# chacha20.py (Member 4)
# The ChaCha20 cipher: makes a "keystream" and XORs it with the data.
#
# The 16-number state is laid out like this:
#   numbers 0-3   : the fixed constants
#   numbers 4-11  : the 32-byte key
#   number  12    : the block counter (which 64-byte block we are making)
#   numbers 13-15 : the 12-byte nonce

from bitwise import add32
from data_utils import bytes_to_words, words_to_bytes
from hchacha20 import CONSTANTS  # reuse the same constants, no copy
from rounds import chacha20_permute

BLOCK_SIZE = 64            # each block gives 64 bytes of keystream
MAX_COUNTER = 0xFFFFFFFF   # the counter is a 32-bit number


# ---------- input checks ----------

def _check_key(key):
    if not isinstance(key, bytes):
        raise TypeError("Key must be bytes")
    if len(key) != 32:
        raise ValueError("Key must be exactly 32 bytes")


def _check_nonce12(nonce12):
    if not isinstance(nonce12, bytes):
        raise TypeError("Nonce must be bytes")
    if len(nonce12) != 12:
        raise ValueError("ChaCha20 nonce must be exactly 12 bytes")


def _check_counter(counter):
    if isinstance(counter, bool) or not isinstance(counter, int):
        raise TypeError("Counter must be an int")
    if not 0 <= counter <= MAX_COUNTER:
        raise ValueError("Counter must fit in 32 bits (0 .. 2**32 - 1)")


def _check_data(data):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Data must be bytes or bytearray")


# Refuse messages so long that the counter would wrap around and repeat keystream.
def _check_counter_room(counter, length):
    blocks_needed = (length + BLOCK_SIZE - 1) // BLOCK_SIZE
    if counter + blocks_needed > MAX_COUNTER + 1:
        raise ValueError("Message too long: the 32-bit block counter would overflow")


# ---------- the block function ----------

# Builds the 16-number starting state: constants + key + counter + nonce.
def chacha20_init_state(key, counter, nonce12):
    _check_key(key)
    _check_counter(counter)
    _check_nonce12(nonce12)
    return CONSTANTS.copy() + bytes_to_words(key) + [counter] + bytes_to_words(nonce12)


# Makes ONE 64-byte block of keystream.
def chacha20_block(key, counter, nonce12):
    initial = chacha20_init_state(key, counter, nonce12)

    # Mix a copy with 20 rounds
    working = initial.copy()
    chacha20_permute(working)

    # Add the original state back in, then turn the 16 numbers into 64 bytes
    final = [add32(w, i) for w, i in zip(working, initial)]
    return words_to_bytes(final)


# ---------- the stream cipher ----------

# Returns `length` bytes of keystream, starting at block number `counter`.
def chacha20_keystream(key, nonce12, length, counter=0):
    _check_counter(counter)
    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise ValueError("Length must be a non-negative int")
    _check_counter_room(counter, length)

    stream = bytearray()
    block_counter = counter
    while len(stream) < length:
        stream.extend(chacha20_block(key, block_counter, nonce12))
        block_counter += 1
    return bytes(stream[:length])


# XOR the data with the keystream, one 64-byte piece at a time.
# Encrypting and decrypting are the same operation.
def chacha20_xor(key, nonce12, data, counter=0):
    _check_data(data)
    _check_counter(counter)
    _check_counter_room(counter, len(data))

    output = bytearray()
    for offset in range(0, len(data), BLOCK_SIZE):
        chunk = data[offset:offset + BLOCK_SIZE]
        block = chacha20_block(key, counter + offset // BLOCK_SIZE, nonce12)
        output.extend(c ^ k for c, k in zip(chunk, block))  # zip stops at the shorter one
    return bytes(output)


def chacha20_encrypt(key, nonce12, plaintext, counter=0):
    return chacha20_xor(key, nonce12, plaintext, counter)


def chacha20_decrypt(key, nonce12, ciphertext, counter=0):
    return chacha20_xor(key, nonce12, ciphertext, counter)
