# XChaCha20 from scratch (college project)

XChaCha20 written in pure Python, with no extra libraries.
It is **educational**: it has no Poly1305, so it does not detect tampering. Do not use it for real secrets.

---

## 1. Quick start

You need Python 3.8 or newer. Open a terminal **inside this folder** (the one that contains `main.py`):

```
python main.py
```

(On some systems the command is `python3 main.py`.)

You will see this menu:

```
  [1] Demo (fixed example)
  [2] Encrypt my own message
  [3] Decrypt a message
  [4] Run the tests
  [0] Exit
```

## 2. Encrypt your own message (option 2)

1. Type your message.
2. Choose the **key**:
   - `1` random key (best), or
   - `2` a passphrase you can remember, or
   - `3` paste a key you already have (64 hex characters).
3. Choose the **nonce**: `1` random (recommended), or `2` paste one (48 hex characters).
4. The program prints every step (subkey, keystream, ciphertext) and then a block called
   **"Keep these to decrypt later"**. **Copy the ciphertext, the nonce, and the key** (or remember the passphrase).

## 3. Decrypt (option 3)

1. Paste the **ciphertext** (hex).
2. Give the **same key** (passphrase or hex).
3. Paste the **same nonce** (hex).

If the key or nonce is wrong you will **not** get an error, only random-looking bytes. That is normal for a stream cipher.

## 4. Run the tests (option 4, or from the terminal)

```
python -m unittest discover -s tests -t . -p "tests_*.py" -v
```

All tests should say `OK`. The file `tests/tests_crosscheck.py` is optional: it compares our code with other libraries
and is skipped unless you run `pip install pycryptodome cryptography`.

---

## 5. What each file does

| File | Owner | Plain-English purpose |
|---|---|---|
| `main.py` | All | The menu you run. Demo, encrypt, decrypt, tests. |
| `user_input.py` | All | Asks the user for message / key / nonce and checks what was typed. |
| `data_utils.py` | Member 1 | Converts text <-> bytes <-> hex <-> 32-bit numbers. |
| `bitwise.py` | Member 1 | The 3 basic operations: add, XOR, rotate (all kept to 32 bits). |
| `quarter_round.py` | Member 2 | Mixes 4 numbers of the state. The smallest building block. |
| `rounds.py` | Member 2 | Repeats quarter rounds to make the 20-round engine. |
| `hchacha20.py` | Member 3 | Key + first 16 bytes of nonce -> 32-byte subkey. |
| `chacha20.py` | Member 4 | Makes 64-byte keystream blocks and XORs them with the data. |
| `xchacha20.py` | Member 4 | Glues HChaCha20 and ChaCha20 together: the final encrypt / decrypt. |
| `tests/` | All | One test file per member, plus `tests_user_input.py` for the menu. |

Order of use: `data_utils` + `bitwise` -> `quarter_round` -> `rounds` -> `hchacha20` -> `chacha20` -> `xchacha20` -> `main`.

## 6. How it works in 6 lines (good for the presentation)

1. Key (32 bytes) and nonce (24 bytes) come in.
2. The key and the **first 16 bytes** of the nonce go into **HChaCha20**, which gives a new 32-byte **subkey**.
3. The **last 8 bytes** of the nonce, with 4 zero bytes in front, become a 12-byte nonce.
4. **ChaCha20** uses the subkey + new nonce + a counter (0, 1, 2, ...) to make the **keystream**, 64 bytes per block.
5. **Ciphertext = plaintext XOR keystream.**
6. Decrypting is the same XOR with the same keystream, so it gives the plaintext back.

## 7. Good to know

- **Never reuse the same key + nonce for two messages.** That leaks information. A random 24-byte nonce makes this safe in practice.
- A **passphrase key** here is just SHA-256 of the text. Fine for learning, not a real password-protection method.
- The tests check our results against the **official published test vectors** (RFC 8439 and the XChaCha20 draft).
  Decrypting correctly alone would not prove the algorithm is right, which is why the vectors matter.
