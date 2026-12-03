# bitwise.py (Member 1)
# Three tiny helpers for 32-bit numbers. ChaCha20 only needs these three
# operations: add, XOR and rotate.

MASK32 = 0xFFFFFFFF  # keeps a number inside 32 bits


# Add two numbers. If the result is bigger than 32 bits it wraps around.
def add32(a, b):
    return (a + b) & MASK32


# XOR two numbers (bits that differ become 1).
def xor32(a, b):
    return (a ^ b) & MASK32


# Rotate left: bits pushed out on the left come back in on the right.
def rotl32(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & MASK32
