# data_utils.py (Member 1)
# Converts data between the forms the cipher needs:
# text <-> bytes <-> hex string, and bytes <-> 32-bit words.


# Text -> bytes (UTF-8, so Arabic and emoji work too).
def text_to_bytes(text):
    return text.encode("utf-8")


# Bytes -> text.
def bytes_to_text(input_bytes):
    return input_bytes.decode("utf-8")


# Bytes -> hex string, e.g. b"\x00\xff" -> "00ff".
def bytes_to_hex(data):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Input must be bytes or bytearray")
    return data.hex()


# Hex string -> bytes, e.g. "00ff" -> b"\x00\xff".
def hex_to_bytes(hex_string):
    if not isinstance(hex_string, str):
        raise TypeError("Input must be a string")
    return bytes.fromhex(hex_string)


# Returns True only if the key is 32 bytes and the nonce is 24 bytes.
def validate_key_nonce(key, nonce):
    if not isinstance(key, bytes) or not isinstance(nonce, bytes):
        return False
    return len(key) == 32 and len(nonce) == 24


# Bytes -> list of 32-bit numbers. Every 4 bytes become one number.
# "Little endian" means the first byte is the least important one.
def bytes_to_words(data):
    if len(data) % 4 != 0:
        raise ValueError("Data length must be a multiple of 4 bytes")

    words = []
    for i in range(0, len(data), 4):
        words.append(int.from_bytes(data[i:i + 4], byteorder='little'))
    return words


# List of 32-bit numbers -> bytes (the reverse of bytes_to_words).
def words_to_bytes(words):
    data = bytearray()
    for word in words:
        data.extend(word.to_bytes(4, byteorder='little'))
    return bytes(data)
