
BLOCK_SIZE = 16
DEFAULT_KEY_HEX = "d8553dc5e527722a3f1b92092fe1af46"

# Bang S-box cua AES
S_BOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

# Bang nghich dao cua S-box
INV_S_BOX = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
]

# Hang so vong dung trong Key Expansion
RCON = [
    0x00,
    0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1B, 0x36,
]


def validate_key_hex(key_hex: str) -> bytes:
    """Kiem tra key AES-128 dang hex va chuyen sang bytes."""
    key_hex = key_hex.strip().lower()
    if len(key_hex) != 32:
        raise ValueError("Key AES-128 phai co dung 32 ky tu hex, tuong duong 16 byte.")
    try:
        return bytes.fromhex(key_hex)
    except ValueError as exc:
        raise ValueError("Key chi duoc chua cac ky tu hex: 0-9, a-f.") from exc


def bytes_to_state(block: bytes) -> list[list[int]]:
    """Chuyen 16 byte thanh ma tran State 4x4 theo dang cot cua AES."""
    return [[block[row + 4 * col] for col in range(4)] for row in range(4)]


def state_to_bytes(state: list[list[int]]) -> bytes:
    """Chuyen State 4x4 ve lai chuoi 16 byte."""
    return bytes(state[row][col] for col in range(4) for row in range(4))


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def add_round_key(state: list[list[int]], round_key: list[list[int]]) -> None:
    for row in range(4):
        for col in range(4):
            state[row][col] ^= round_key[row][col]


def sub_bytes(state: list[list[int]]) -> None:
    for row in range(4):
        for col in range(4):
            state[row][col] = S_BOX[state[row][col]]


def inv_sub_bytes(state: list[list[int]]) -> None:
    for row in range(4):
        for col in range(4):
            state[row][col] = INV_S_BOX[state[row][col]]


def shift_rows(state: list[list[int]]) -> None:
    # Hang 0 giu nguyen, hang 1 dich trai 1 byte, hang 2 dich trai 2 byte, ...
    for row in range(1, 4):
        state[row] = state[row][row:] + state[row][:row]


def inv_shift_rows(state: list[list[int]]) -> None:
    # Dich nguoc lai so voi ShiftRows
    for row in range(1, 4):
        state[row] = state[row][-row:] + state[row][:-row]


def gf_mul(a: int, b: int) -> int:
    """Nhan hai so trong truong huu han GF(2^8)."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        high_bit = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit:
            a ^= 0x1B
        b >>= 1
    return result


def mix_columns(state: list[list[int]]) -> None:
    for col in range(4):
        a0, a1, a2, a3 = [state[row][col] for row in range(4)]
        state[0][col] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3
        state[1][col] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3
        state[2][col] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3)
        state[3][col] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2)


def inv_mix_columns(state: list[list[int]]) -> None:
    for col in range(4):
        a0, a1, a2, a3 = [state[row][col] for row in range(4)]
        state[0][col] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9)
        state[1][col] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13)
        state[2][col] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11)
        state[3][col] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14)


def rot_word(word: list[int]) -> list[int]:
    return word[1:] + word[:1]


def sub_word(word: list[int]) -> list[int]:
    return [S_BOX[b] for b in word]


def key_expansion(key: bytes) -> list[list[list[int]]]:
    """Mo rong khoa AES-128 thanh 11 khoa vong."""
    if len(key) != 16:
        raise ValueError("AES-128 can khoa 16 byte.")

    # AES-128 co Nk = 4 word, Nr = 10 vong, tong cong 44 word.
    words = [list(key[4 * i:4 * i + 4]) for i in range(4)]

    for i in range(4, 44):
        temp = words[i - 1].copy()
        if i % 4 == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= RCON[i // 4]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])

    round_keys = []
    for round_index in range(11):
        round_key = [[words[4 * round_index + col][row] for col in range(4)] for row in range(4)]
        round_keys.append(round_key)
    return round_keys


def encrypt_block(block: bytes, key: bytes) -> bytes:
    """Ma hoa dung 1 khoi 16 byte bang AES-128."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("Moi block phai co dung 16 byte.")

    state = bytes_to_state(block)
    round_keys = key_expansion(key)

    add_round_key(state, round_keys[0])

    for round_index in range(1, 10):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[round_index])

    # Vong cuoi khong co MixColumns
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[10])

    return state_to_bytes(state)


def decrypt_block(block: bytes, key: bytes) -> bytes:
    """Giai ma dung 1 khoi 16 byte bang AES-128."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("Moi block phai co dung 16 byte.")

    state = bytes_to_state(block)
    round_keys = key_expansion(key)

    add_round_key(state, round_keys[10])

    for round_index in range(9, 0, -1):
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, round_keys[round_index])
        inv_mix_columns(state)

    inv_shift_rows(state)
    inv_sub_bytes(state)
    add_round_key(state, round_keys[0])

    return state_to_bytes(state)


def pkcs7_pad(data: bytes) -> bytes:
    """Them padding de do dai du lieu la boi so cua 16 byte."""
    padding_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([padding_len] * padding_len)


def pkcs7_unpad(data: bytes) -> bytes:
    """Xoa padding PKCS#7 sau khi giai ma."""
    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError("Du lieu padding khong hop le.")
    padding_len = data[-1]
    if padding_len < 1 or padding_len > BLOCK_SIZE:
        raise ValueError("Padding khong hop le.")
    if data[-padding_len:] != bytes([padding_len] * padding_len):
        raise ValueError("Padding khong hop le.")
    return data[:-padding_len]


def encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    """Ma hoa nhieu block bang che do ECB de minh hoa."""
    padded = pkcs7_pad(plaintext)
    ciphertext = b""
    for i in range(0, len(padded), BLOCK_SIZE):
        ciphertext += encrypt_block(padded[i:i + BLOCK_SIZE], key)
    return ciphertext


def decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes:
    """Giai ma nhieu block bang che do ECB de minh hoa."""
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext phai co do dai la boi so cua 16 byte.")
    plaintext = b""
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        plaintext += decrypt_block(ciphertext[i:i + BLOCK_SIZE], key)
    return pkcs7_unpad(plaintext)


def self_test() -> None:
    """Kiem tra nhanh bang test vector AES-128 chuan."""
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected_ciphertext = "69c4e0d86a7b0430d8cdb78070b4c55a"
    actual_ciphertext = encrypt_block(plaintext, key).hex()

    if actual_ciphertext != expected_ciphertext:
        raise AssertionError(
            f"Self-test that bai! Ket qua dung phai la {expected_ciphertext}, nhung nhan duoc {actual_ciphertext}."
        )

    decrypted = decrypt_block(bytes.fromhex(actual_ciphertext), key)
    if decrypted != plaintext:
        raise AssertionError("Self-test giai ma that bai!")


def main() -> None:
    self_test()
    print("Self-test AES-128: OK")
    print()
    print("Key mac dinh (hex):", DEFAULT_KEY_HEX)
    key_hex = input(f"Nhap key AES-128 dang hex 32 ky tu:").strip()

    key = validate_key_hex(key_hex)
    plaintext_text = input("Nhap plaintext can ma hoa: ")
    plaintext = plaintext_text.encode("utf-8")

    ciphertext = encrypt_ecb(plaintext, key)
    decrypted = decrypt_ecb(ciphertext, key)

    print("\n--- Ket qua ---")
    print("Key hex       :", key.hex())
    print("Plaintext     :", plaintext_text)
    print("Ciphertext hex:", ciphertext.hex())
    print("Decrypted     :", decrypted.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
