# rounds.py (Member 2)
# Builds the 20-round engine out of quarter rounds.
# The state is 16 numbers, think of it as a 4x4 grid:
#     0  1  2  3
#     4  5  6  7
#     8  9 10 11
#    12 13 14 15
# HChaCha20 and ChaCha20 both use this engine, so it is written only once.

from quarter_round import quarter_round


# Stops early if the state does not have exactly 16 numbers.
def _check_state(state):
    if len(state) != 16:
        raise ValueError("State must contain exactly 16 words")


# One quarter round on each column of the grid (changes the list in place).
def column_round(state):
    _check_state(state)
    quarter_round(state, 0, 4, 8, 12)
    quarter_round(state, 1, 5, 9, 13)
    quarter_round(state, 2, 6, 10, 14)
    quarter_round(state, 3, 7, 11, 15)
    return state


# One quarter round on each diagonal of the grid (changes the list in place).
def diagonal_round(state):
    _check_state(state)
    quarter_round(state, 0, 5, 10, 15)
    quarter_round(state, 1, 6, 11, 12)
    quarter_round(state, 2, 7, 8, 13)
    quarter_round(state, 3, 4, 9, 14)
    return state


# 20 rounds = 10 times (column round + diagonal round). Changes the list in place.
def chacha20_permute(state):
    _check_state(state)
    for _ in range(10):
        column_round(state)
        diagonal_round(state)
    return state


# Same as above, but works on a copy so the original list stays untouched.
def rounds20(state):
    _check_state(state)
    result = list(state)
    chacha20_permute(result)
    return result
