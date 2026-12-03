# user_input.py
# Asks the user for the message, key and nonce, and checks what was typed.
# If the input is wrong, it explains the problem and asks again.
#
# The "parse" functions only check text (easy to test).
# The "ask" functions talk to the user with input().

import hashlib
import os

KEY_SIZE = 32     # bytes
NONCE_SIZE = 24   # bytes


# ---------- checking text (no input() here) ----------

# Turns typed hex into bytes. Spaces and ":" are ignored.
# Raises ValueError with a friendly message if it is not valid.
def parse_hex(text, size_bytes, name):
    cleaned = text.replace(" ", "").replace(":", "").strip()
    expected = size_bytes * 2

    if len(cleaned) != expected:
        raise ValueError(
            f"{name} must be {expected} hex characters ({size_bytes} bytes), "
            f"but you typed {len(cleaned)}."
        )
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError(f"{name} may only contain the characters 0-9 and a-f.")


# Same idea for a ciphertext, which can have any length (but not empty).
def parse_ciphertext_hex(text):
    cleaned = text.replace(" ", "").replace(":", "").strip()
    if cleaned == "":
        raise ValueError("Ciphertext is empty.")
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError("Ciphertext must be hex (characters 0-9 and a-f, even length).")


# Turns a passphrase into a 32-byte key using SHA-256.
# Good enough for learning, NOT a safe way to protect real passwords.
def key_from_passphrase(passphrase):
    if passphrase == "":
        raise ValueError("Passphrase cannot be empty.")
    return hashlib.sha256(passphrase.encode("utf-8")).digest()


# ---------- asking the user ----------

# Shows numbered options and returns the number the user picked.
def _choose(question, options):
    print(f"\n{question}")
    for number, text in options.items():
        print(f"  [{number}] {text}")

    while True:
        answer = input("Your choice: ").strip()
        if answer in options:
            return answer
        print("  Please type one of: " + ", ".join(options))


# Keeps asking until the parser accepts the answer.
def _ask_until_valid(prompt, parser):
    while True:
        try:
            return parser(input(prompt))
        except ValueError as error:
            print(f"  Problem: {error} Try again.")


# Asks for the text to encrypt (cannot be empty).
def ask_message():
    while True:
        message = input("\nType the message to encrypt: ")
        if message.strip() != "":
            return message
        print("  The message is empty. Try again.")


# Asks how to get the 32-byte key. Returns (key, how_it_was_made).
# For decryption we never offer "random", because the key must match the one used before.
def ask_key(for_decrypt=False):
    options = {"1": "Generate a random key (recommended)",
               "2": "Use a passphrase (easy to remember)",
               "3": f"Paste a key in hex ({KEY_SIZE * 2} characters)"}
    if for_decrypt:
        del options["1"]

    choice = _choose("How do you want to give the KEY?", options)

    if choice == "1":
        return os.urandom(KEY_SIZE), "random"
    if choice == "2":
        key = _ask_until_valid("Passphrase: ", key_from_passphrase)
        return key, "passphrase"
    key = _ask_until_valid("Key (hex): ", lambda t: parse_hex(t, KEY_SIZE, "Key"))
    return key, "hex"


# Asks how to get the 24-byte nonce. When encrypting, a random one is the safe choice.
def ask_nonce(for_decrypt=False):
    if for_decrypt:
        return _ask_until_valid(
            "\nNonce (hex, 48 characters): ",
            lambda t: parse_hex(t, NONCE_SIZE, "Nonce"),
        )

    options = {"1": "Generate a random nonce (recommended)",
               "2": f"Paste a nonce in hex ({NONCE_SIZE * 2} characters)"}
    choice = _choose("How do you want to give the NONCE?", options)

    if choice == "1":
        return os.urandom(NONCE_SIZE)
    return _ask_until_valid("Nonce (hex): ", lambda t: parse_hex(t, NONCE_SIZE, "Nonce"))


# Asks for the ciphertext (hex) that should be decrypted.
def ask_ciphertext():
    return _ask_until_valid("\nCiphertext (hex): ", parse_ciphertext_hex)
