# main.py - START HERE:  python main.py
# A small menu: demo, encrypt your own message, decrypt, run the tests.

import os
import sys
import unittest

from data_utils import bytes_to_hex, bytes_to_text, text_to_bytes
from user_input import ask_ciphertext, ask_key, ask_message, ask_nonce
from xchacha20 import (
    xchacha20_decrypt,
    xchacha20_encrypt,
    xchacha20_keystream,
    xchacha20_setup,
)

# Fixed values used by the demo, so it prints the same result every time
DEMO_KEY = bytes(range(32))
DEMO_NONCE = bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617")
DEMO_MESSAGE = "XChaCha20 from scratch in Python - encrypt me, then decrypt me!"


# ---------- printing helpers ----------

def heading(title):
    print(f"\n=== {title} " + "=" * max(0, 60 - len(title)))


# Prints bytes as hex, 32 bytes per row.
def hex_rows(data, width=32):
    rows = [bytes_to_hex(data[i:i + width]) for i in range(0, len(data), width)]
    return "\n".join("    " + row for row in rows) or "    (empty)"


# ---------- the encrypt / decrypt steps (shared by demo and menu) ----------

# Encrypts `message` and prints every step. Returns the ciphertext bytes.
def show_encryption(message, key, nonce):
    plaintext = text_to_bytes(message)
    subkey, chacha_nonce = xchacha20_setup(key, nonce)

    heading("Inputs")
    print(f"Key        (32 bytes): {bytes_to_hex(key)}")
    print(f"Nonce      (24 bytes): {bytes_to_hex(nonce)}")
    print(f"Message    ({len(plaintext)} bytes): {message!r}")

    heading("Subkey and keystream")
    print(f"Subkey     (32 bytes): {bytes_to_hex(subkey)}")
    print(f"ChaCha20 nonce (12 bytes): {bytes_to_hex(chacha_nonce)}")
    print("First 64 bytes of keystream:")
    print(hex_rows(xchacha20_keystream(key, nonce, 64)))

    ciphertext = xchacha20_encrypt(key, nonce, plaintext)
    heading("Ciphertext")
    print(hex_rows(ciphertext))
    return ciphertext


# Decrypts `ciphertext` and prints the result. Returns the plaintext bytes.
def show_decryption(ciphertext, key, nonce):
    plaintext = xchacha20_decrypt(key, nonce, ciphertext)

    heading("Decrypted")
    try:
        print(f"Text: {bytes_to_text(plaintext)!r}")
    except UnicodeDecodeError:
        # Happens when the key or nonce is wrong: the bytes are just noise
        print("These bytes are not valid text. The key or nonce is probably wrong.")
        print("Raw bytes (hex):")
        print(hex_rows(plaintext))
    return plaintext


# ---------- menu actions ----------

# Option 1: fixed example, nothing to type.
def demo():
    ciphertext = show_encryption(DEMO_MESSAGE, DEMO_KEY, DEMO_NONCE)
    plaintext = show_decryption(ciphertext, DEMO_KEY, DEMO_NONCE)

    heading("Check")
    ok = plaintext == text_to_bytes(DEMO_MESSAGE)
    print(f"Decrypted bytes match the original: {'PASS' if ok else 'FAIL'}")
    return ok


# Option 2: the user gives message, key and nonce.
# Returns (key, nonce, ciphertext_hex) so it can be tested.
def encrypt_flow():
    message = ask_message()
    key, key_source = ask_key()
    nonce = ask_nonce()

    ciphertext = show_encryption(message, key, nonce)

    heading("Keep these to decrypt later")
    print(f"Ciphertext : {bytes_to_hex(ciphertext)}")
    print(f"Nonce      : {bytes_to_hex(nonce)}")
    if key_source == "passphrase":
        print("Key        : (use the same passphrase)")
    else:
        print(f"Key        : {bytes_to_hex(key)}")
    return key, nonce, bytes_to_hex(ciphertext)


# Option 3: the user gives ciphertext, key and nonce.
def decrypt_flow():
    ciphertext = ask_ciphertext()
    key, _ = ask_key(for_decrypt=True)
    nonce = ask_nonce(for_decrypt=True)
    return show_decryption(ciphertext, key, nonce)


# Option 4: run every test in the tests/ folder.
def run_tests():
    heading("Test suite")
    root = os.path.dirname(os.path.abspath(__file__))
    suite = unittest.defaultTestLoader.discover(
        os.path.join(root, "tests"), pattern="tests_*.py", top_level_dir=root
    )
    return unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful()


MENU = """
XChaCha20 (educational - no authentication, do not protect real data)
  [1] Demo (fixed example)
  [2] Encrypt my own message
  [3] Decrypt a message
  [4] Run the tests
  [0] Exit"""


def main():
    actions = {"1": demo, "2": encrypt_flow, "3": decrypt_flow, "4": run_tests}
    try:
        while True:
            print(MENU)
            choice = input("Your choice: ").strip()
            if choice == "0":
                break
            if choice in actions:
                actions[choice]()
            else:
                print("  Please type 0, 1, 2, 3 or 4.")
    except (KeyboardInterrupt, EOFError):
        print()  # Ctrl+C or end of input: leave quietly
    print("Bye!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
