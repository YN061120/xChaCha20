# quarter_round.py (Member 2)
# The smallest building block of ChaCha20. It mixes four numbers of the
# 16-number state using only add, XOR and rotate.
#
# state    : the list of 16 numbers (changed in place)
# a, b, c, d : the four positions in that list to mix

from bitwise import add32, xor32, rotl32


def quarter_round(state, a, b, c, d):
    # Step 1
    state[a] = add32(state[a], state[b])
    state[d] = rotl32(xor32(state[d], state[a]), 16)

    # Step 2
    state[c] = add32(state[c], state[d])
    state[b] = rotl32(xor32(state[b], state[c]), 12)

    # Step 3
    state[a] = add32(state[a], state[b])
    state[d] = rotl32(xor32(state[d], state[a]), 8)

    # Step 4
    state[c] = add32(state[c], state[d])
    state[b] = rotl32(xor32(state[b], state[c]), 7)
