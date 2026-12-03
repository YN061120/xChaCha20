# Tests for the interactive part: input checking, the prompts, and the menu flows.
# The prompts are tested by faking what the user types (mock.patch on input()).
import contextlib
import io
import unittest
from unittest import mock

import main
from user_input import (
    ask_ciphertext,
    ask_key,
    ask_message,
    ask_nonce,
    key_from_passphrase,
    parse_ciphertext_hex,
    parse_hex,
)


# Runs `function` while pretending the user typed `answers`. Hides the printed text.
def run_with_input(answers, function, *args):
    with mock.patch("builtins.input", side_effect=answers):
        with contextlib.redirect_stdout(io.StringIO()):
            return function(*args)


# Same, but also returns everything that was printed.
def run_and_capture(answers, function, *args):
    buffer = io.StringIO()
    with mock.patch("builtins.input", side_effect=answers):
        with contextlib.redirect_stdout(buffer):
            result = function(*args)
    return result, buffer.getvalue()


# --- checking typed text ---
class TestParsers(unittest.TestCase):
    def test_parse_hex_accepts_valid_key(self):
        self.assertEqual(parse_hex("00" * 32, 32, "Key"), bytes(32))

    def test_parse_hex_ignores_spaces_colons_and_case(self):
        self.assertEqual(parse_hex("AB:cd ef 01", 4, "Nonce"), bytes.fromhex("abcdef01"))

    def test_parse_hex_wrong_length(self):
        with self.assertRaises(ValueError) as error:
            parse_hex("00" * 31, 32, "Key")
        self.assertIn("64", str(error.exception))      # tells the user what length is needed

    def test_parse_hex_bad_characters(self):
        with self.assertRaises(ValueError):
            parse_hex("zz" * 32, 32, "Key")

    def test_parse_ciphertext(self):
        self.assertEqual(parse_ciphertext_hex("00 ff"), b"\x00\xff")
        for bad in ["", "   ", "abc", "xyz1"]:         # empty, odd length, not hex
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_ciphertext_hex(bad)

    def test_key_from_passphrase_known_answer(self):
        # SHA-256("abc") is a well-known value, so this cannot pass by accident
        self.assertEqual(
            key_from_passphrase("abc").hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_key_from_passphrase(self):
        key = key_from_passphrase("my secret")
        self.assertEqual(len(key), 32)
        self.assertEqual(key, key_from_passphrase("my secret"))     # same input, same key
        self.assertNotEqual(key, key_from_passphrase("my secret!"))
        with self.assertRaises(ValueError):
            key_from_passphrase("")


# --- the prompts ---
class TestPrompts(unittest.TestCase):
    def test_ask_message_repeats_until_not_empty(self):
        self.assertEqual(run_with_input(["", "   ", "hello"], ask_message), "hello")

    def test_ask_key_random(self):
        key, source = run_with_input(["1"], ask_key)
        self.assertEqual((len(key), source), (32, "random"))

    def test_ask_key_random_is_different_each_time(self):
        first, _ = run_with_input(["1"], ask_key)
        second, _ = run_with_input(["1"], ask_key)
        self.assertNotEqual(first, second)

    def test_ask_key_passphrase(self):
        key, source = run_with_input(["2", "my secret"], ask_key)
        self.assertEqual((key, source), (key_from_passphrase("my secret"), "passphrase"))

    def test_ask_key_hex_with_retry_after_mistakes(self):
        key, source = run_with_input(["3", "1234", "zz" * 32, "00" * 32], ask_key)
        self.assertEqual((key, source), (bytes(32), "hex"))

    def test_ask_key_invalid_menu_choice_then_valid(self):
        key, _ = run_with_input(["9", "", "1"], ask_key)
        self.assertEqual(len(key), 32)

    def test_decrypt_does_not_offer_random_key(self):
        _, printed = run_and_capture(["1", "2", "pass"], ask_key, True)   # "1" must be rejected
        self.assertNotIn("random", printed.split("Please type")[0])
        self.assertIn("Please type one of: 2, 3", printed)

    def test_ask_nonce_random_and_hex(self):
        self.assertEqual(len(run_with_input(["1"], ask_nonce)), 24)
        self.assertEqual(run_with_input(["2", "11" * 24], ask_nonce), bytes([0x11]) * 24)

    def test_ask_nonce_for_decrypt_goes_straight_to_hex(self):
        self.assertEqual(run_with_input(["22" * 24], ask_nonce, True), bytes([0x22]) * 24)

    def test_ask_ciphertext_retries(self):
        self.assertEqual(run_with_input(["", "xyz", "0a0b"], ask_ciphertext), b"\x0a\x0b")


# --- the menu flows, start to finish ---
class TestFlows(unittest.TestCase):
    def test_encrypt_then_decrypt_with_random_key(self):
        (key, nonce, ct_hex), _ = run_and_capture(["Hello, مرحبا!", "1", "1"], main.encrypt_flow)
        plaintext, printed = run_and_capture(
            [ct_hex, "3", key.hex(), nonce.hex()], main.decrypt_flow
        )
        self.assertEqual(plaintext.decode("utf-8"), "Hello, مرحبا!")
        self.assertIn("Hello, مرحبا!", printed)

    def test_encrypt_then_decrypt_with_passphrase(self):
        (key, nonce, ct_hex), printed = run_and_capture(
            ["secret text", "2", "my pass", "1"], main.encrypt_flow
        )
        self.assertIn("use the same passphrase", printed)
        plaintext, _ = run_and_capture(
            [ct_hex, "2", "my pass", nonce.hex()], main.decrypt_flow
        )
        self.assertEqual(plaintext, b"secret text")

    def test_decrypt_flow_rejects_random_key_option(self):
        (key, nonce, ct_hex), _ = run_and_capture(["hello world", "1", "1"], main.encrypt_flow)
        # the user first tries "1" (random key). It must be refused, then "3" (hex) works.
        plaintext, _ = run_and_capture(
            [ct_hex, "1", "3", key.hex(), nonce.hex()], main.decrypt_flow
        )
        self.assertEqual(plaintext, b"hello world")

    def test_wrong_passphrase_gives_garbage_not_the_message(self):
        (key, nonce, ct_hex), _ = run_and_capture(
            ["secret text", "2", "right pass", "1"], main.encrypt_flow
        )
        plaintext, printed = run_and_capture(
            [ct_hex, "2", "wrong pass", nonce.hex()], main.decrypt_flow
        )
        self.assertNotEqual(plaintext, b"secret text")
        self.assertNotIn("secret text", printed)

    def test_wrong_key_that_is_not_valid_text_is_handled(self):
        # With a wrong key the bytes are random. This used to be a crash risk (UnicodeDecodeError).
        message = "x" * 200       # long message makes invalid UTF-8 essentially certain
        (key, nonce, ct_hex), _ = run_and_capture([message, "1", "1"], main.encrypt_flow)
        plaintext, printed = run_and_capture(
            [ct_hex, "3", "00" * 32, nonce.hex()], main.decrypt_flow
        )
        self.assertNotEqual(plaintext, message.encode())
        self.assertIn("not valid text", printed)

    def test_demo_passes(self):
        ok, printed = run_and_capture([], main.demo)
        self.assertTrue(ok)
        self.assertIn("PASS", printed)

    def test_menu_runs_demo_and_exits(self):
        result, printed = run_and_capture(["x", "1", "0"], main.main)
        self.assertEqual(result, 0)
        self.assertIn("Please type 0, 1, 2, 3 or 4", printed)   # "x" was rejected
        self.assertIn("PASS", printed)
        self.assertIn("Bye!", printed)

    def test_menu_survives_ctrl_c_and_end_of_input(self):
        for stop in (KeyboardInterrupt, EOFError):
            with self.subTest(stop=stop.__name__):
                result, printed = run_and_capture(stop, main.main)
                self.assertEqual(result, 0)
                self.assertIn("Bye!", printed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
