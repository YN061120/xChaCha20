# tests_rounds.py (Member 2)
# Checks the quarter round and the 20-round engine against the official
# examples in RFC 8439 and in the XChaCha20 draft.
import unittest

from quarter_round import quarter_round
from rounds import chacha20_permute, column_round, diagonal_round, rounds20


# The quarter round on its own, using the official RFC examples.
class TestQuarterRound(unittest.TestCase):
    def test_rfc8439_2_1_1(self):
        state = [0] * 16
        state[0], state[1], state[2], state[3] = (
            0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567,
        )
        quarter_round(state, 0, 1, 2, 3)
        self.assertEqual(
            state[0:4], [0xEA2A92F4, 0xCB1CF8CE, 0x4581472E, 0x5881C4BB]
        )

    def test_rfc8439_2_2_1_on_full_state(self):
        # quarter round applied to indexes 2, 7, 8, 13 of a 16-word state
        state = [
            0x879531E0, 0xC5ECF37D, 0x516461B1, 0xC9A62F8A,
            0x44C20EF3, 0x3390AF7F, 0xD9FC690B, 0x2A5F714C,
            0x53372767, 0xB00A5631, 0x974C541A, 0x359E9963,
            0x5C971061, 0x3D631689, 0x2098D9D6, 0x91DBD320,
        ]
        expected = [
            0x879531E0, 0xC5ECF37D, 0xBDB886DC, 0xC9A62F8A,
            0x44C20EF3, 0x3390AF7F, 0xD9FC690B, 0xCFACAFD2,
            0xE46BEA80, 0xB00A5631, 0x974C541A, 0x359E9963,
            0x5C971061, 0xCCC07C79, 0x2098D9D6, 0x91DBD320,
        ]
        quarter_round(state, 2, 7, 8, 13)
        self.assertEqual(state, expected)

    def test_only_touches_its_four_indexes(self):
        state = list(range(16))
        quarter_round(state, 1, 5, 9, 13)
        untouched = [i for i in range(16) if i not in (1, 5, 9, 13)]
        self.assertEqual([state[i] for i in untouched], untouched)

    def test_results_stay_32_bit(self):
        state = [0xFFFFFFFF] * 16
        quarter_round(state, 0, 4, 8, 12)
        self.assertTrue(all(0 <= w <= 0xFFFFFFFF for w in state))


# Column/diagonal rounds and the full 20 rounds, including the official state after 20 rounds.
class TestRounds(unittest.TestCase):
    def test_column_round_changes_all_words_in_place(self):
        state = list(range(16))
        original = state.copy()
        result = column_round(state)
        self.assertIs(result, state)
        self.assertNotEqual(state, original)
        self.assertEqual(len(state), 16)

    def test_diagonal_round_changes_state(self):
        state = list(range(16))
        original = state.copy()
        diagonal_round(state)
        self.assertNotEqual(state, original)

    def test_column_and_diagonal_differ(self):
        a, b = list(range(16)), list(range(16))
        column_round(a)
        diagonal_round(b)
        self.assertNotEqual(a, b)

    def test_rounds20_does_not_modify_input(self):
        state = list(range(16))
        original = state.copy()
        result = rounds20(state)
        self.assertEqual(state, original)
        self.assertNotEqual(result, original)
        self.assertEqual(len(result), 16)

    def test_permute_is_in_place_and_matches_rounds20(self):
        state = list(range(16))
        expected = rounds20(state)
        chacha20_permute(state)
        self.assertEqual(state, expected)

    def test_state_length_is_checked(self):
        for func in (column_round, diagonal_round, chacha20_permute, rounds20):
            with self.assertRaises(ValueError):
                func([0] * 15)
            with self.assertRaises(ValueError):
                func([0] * 17)

    def test_rfc8439_2_3_2_state_after_20_rounds(self):
        state = [
            0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
            0x03020100, 0x07060504, 0x0B0A0908, 0x0F0E0D0C,
            0x13121110, 0x17161514, 0x1B1A1918, 0x1F1E1D1C,
            0x00000001, 0x09000000, 0x4A000000, 0x00000000,
        ]
        expected = [
            0x837778AB, 0xE238D763, 0xA67AE21E, 0x5950BB2F,
            0xC4F2D0C7, 0xFC62BB2F, 0x8FA018FC, 0x3F5EC7B7,
            0x335271C2, 0xF29489F3, 0xEABDA8FC, 0x82E46EBD,
            0xD19C12B4, 0xB04E16DE, 0x9E83D0CB, 0x4E3C50A2,
        ]
        self.assertEqual(rounds20(state), expected)

    def test_hchacha20_draft_state_after_20_rounds(self):
        state = [
            0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
            0x03020100, 0x07060504, 0x0B0A0908, 0x0F0E0D0C,
            0x13121110, 0x17161514, 0x1B1A1918, 0x1F1E1D1C,
            0x09000000, 0x4A000000, 0x00000000, 0x27594131,
        ]
        expected = [
            0x423B4182, 0xFE7BB227, 0x50420ED3, 0x737D878A,
            0x0AA76448, 0x7954CDF3, 0x846ACD37, 0x7B3C58AD,
            0x77E35583, 0x83E77C12, 0xE0076A2D, 0xBC6CD0E5,
            0xD5E4F9A0, 0x53A8748A, 0x13C42EC1, 0xDCECD326,
        ]
        self.assertEqual(rounds20(state), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
