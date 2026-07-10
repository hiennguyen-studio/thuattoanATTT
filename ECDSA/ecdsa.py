"""
ecdsa.py
Cai dat thuat toan ECDSA bang Python tu cac buoc co ban.
Khong su dung thu vien mat ma co san nhu cryptography, PyCryptodome, OpenSSL hay hashlib.

Chuong trinh su dung:
- SHA-256 tu cai dat trong file nay de bam thong diep.
- Duong cong elliptic NIST P-256 / secp256r1.
- ECDSA de ky va xac minh chu ky so.

Luu y: File nay phu hop cho muc dich hoc tap va viet tieu luan.
Khi xay dung he thong that, nen dung thu vien mat ma chuan da duoc kiem thu.
"""

import secrets
import time

# ==========================================================
# 1. CAI DAT SHA-256 TU DAU
# ==========================================================

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

INITIAL_HASH = [
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19,
]

MASK_32 = 0xFFFFFFFF


def rotr(x, n):
    """Xoay phai 32 bit."""
    return ((x >> n) | (x << (32 - n))) & MASK_32


def sha256(data):
    """
    Ham bam SHA-256 tu cai dat.
    Input: bytes
    Output: bytes gom 32 byte, tuong duong 256 bit
    """
    if isinstance(data, str):
        data = data.encode("utf-8")

    message = bytearray(data)
    original_bit_length = len(message) * 8

    # Padding: them bit 1, sau do them cac bit 0
    message.append(0x80)
    while (len(message) % 64) != 56:
        message.append(0)

    # Them 64 bit bieu dien do dai ban dau cua thong diep
    message += original_bit_length.to_bytes(8, "big")

    h = INITIAL_HASH[:]

    # Xu ly tung block 512 bit
    for i in range(0, len(message), 64):
        block = message[i:i + 64]

        # Chia block thanh 16 word 32 bit
        w = []
        for j in range(0, 64, 4):
            w.append(int.from_bytes(block[j:j + 4], "big"))

        # Mo rong 16 word thanh 64 word
        for j in range(16, 64):
            s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >> 3)
            s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >> 10)
            w.append((w[j - 16] + s0 + w[j - 7] + s1) & MASK_32)

        a, b, c, d, e, f, g, hh = h

        # 64 vong nen cua SHA-256
        for j in range(64):
            S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (hh + S1 + ch + K[j] + w[j]) & MASK_32
            S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & MASK_32

            hh = g
            g = f
            f = e
            e = (d + temp1) & MASK_32
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & MASK_32

        h = [
            (h[0] + a) & MASK_32,
            (h[1] + b) & MASK_32,
            (h[2] + c) & MASK_32,
            (h[3] + d) & MASK_32,
            (h[4] + e) & MASK_32,
            (h[5] + f) & MASK_32,
            (h[6] + g) & MASK_32,
            (h[7] + hh) & MASK_32,
        ]

    return b"".join(x.to_bytes(4, "big") for x in h)


def sha256_hex(data):
    """Tra ve SHA-256 duoi dang chuoi hex."""
    return sha256(data).hex()

# THAM SO DUONG CONG ELLIPTIC NIST P-256 / SECP256R1
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff

a = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc

b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b

G = (
    0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
    0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
)

n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551

# Diem vo cuc duoc ky hieu bang None
O = None


# ==========================================================
# 3. CAC HAM TOAN HOC CHO DUONG CONG ELLIPTIC
# ==========================================================

def mod_inverse(x, m):
    """Tim nghich dao modulo bang thuat toan Euclid mo rong."""
    if x == 0:
        raise ZeroDivisionError("Khong co nghich dao modulo cho 0")

    x = x % m
    old_r, r = x, m
    old_s, s = 1, 0

    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s

    if old_r != 1:
        raise ValueError("Khong ton tai nghich dao modulo")

    return old_s % m


def is_on_curve(P):
    """Kiem tra mot diem co nam tren duong cong hay khong."""
    if P is O:
        return True

    x, y = P
    left = (y * y) % p
    right = (x * x * x + a * x + b) % p
    return left == right


def point_add(P, Q):
    """Cong hai diem P va Q tren duong cong elliptic."""
    if P is O:
        return Q
    if Q is O:
        return P

    if not is_on_curve(P) or not is_on_curve(Q):
        raise ValueError("Diem khong nam tren duong cong")

    x1, y1 = P
    x2, y2 = Q

    # Neu P va Q doi nhau thi ket qua la diem vo cuc
    if x1 == x2 and (y1 + y2) % p == 0:
        return O

    # Cong hai diem khac nhau
    if P != Q:
        slope = ((y2 - y1) * mod_inverse(x2 - x1, p)) % p
    else:
        # Nhan doi diem P
        slope = ((3 * x1 * x1 + a) * mod_inverse(2 * y1, p)) % p

    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p

    R = (x3, y3)
    if not is_on_curve(R):
        raise ValueError("Ket qua khong nam tren duong cong")

    return R


def scalar_mult(k, P):
    """Nhan mot diem P voi so nguyen k bang phuong phap double-and-add."""
    if k % n == 0 or P is O:
        return O

    if k < 0:
        x, y = P
        return scalar_mult(-k, (x, -y % p))

    result = O
    addend = P

    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1

    return result


# ==========================================================
# 4. SINH KHOA, KY VA XAC MINH ECDSA
# ==========================================================

def generate_private_key():
    """Sinh khoa rieng ngau nhien trong khoang [1, n - 1]."""
    return secrets.randbelow(n - 1) + 1


def get_public_key(private_key):
    """Tinh khoa cong khai Q = d * G."""
    if not (1 <= private_key < n):
        raise ValueError("Khoa rieng phai nam trong khoang [1, n - 1]")

    public_key = scalar_mult(private_key, G)
    return public_key


def message_to_int(message):
    """Bam thong diep bang SHA-256 roi chuyen thanh so nguyen."""
    digest = sha256(message)
    return int.from_bytes(digest, "big")


def sign(message, private_key):
    """
    Tao chu ky ECDSA cho thong diep.
    Output: cap chu ky (r, s)
    """
    z = message_to_int(message)

    while True:
        # k la so ngau nhien tam thoi, chi duoc dung mot lan
        k = secrets.randbelow(n - 1) + 1
        R = scalar_mult(k, G)

        if R is O:
            continue

        r = R[0] % n
        if r == 0:
            continue

        k_inv = mod_inverse(k, n)
        s = (k_inv * (z + r * private_key)) % n
        if s == 0:
            continue

        # Dua s ve dang nho hon de chu ky gon va thong dung hon
        if s > n // 2:
            s = n - s

        return (r, s)


def verify(message, signature, public_key):
    """Xac minh chu ky ECDSA bang khoa cong khai."""
    if not is_on_curve(public_key):
        return False

    r, s = signature

    if not (1 <= r < n and 1 <= s < n):
        return False

    z = message_to_int(message)
    w = mod_inverse(s, n)
    u1 = (z * w) % n
    u2 = (r * w) % n

    P = point_add(scalar_mult(u1, G), scalar_mult(u2, public_key))

    if P is O:
        return False

    return (P[0] % n) == r

# 5. CHUONG TRINH CHAY THU
def short_hex(value, length=32):
    """Rut gon so hex khi in ra man hinh."""
    hex_value = hex(value)[2:]
    if len(hex_value) <= length:
        return hex_value
    return hex_value[:length] + "..."


def main():
    print("========== CHUONG TRINH ECDSA ==========")
    print("Duong cong su dung: NIST P-256 / secp256r1")
    print()
    message = input("Nhap thong diep can ky: ")
    start_time = time.perf_counter()
    private_key = generate_private_key()
    public_key = get_public_key(private_key)
    signature = sign(message, private_key)
    is_valid = verify(message, signature, public_key)

    # Thu sua thong diep de kiem tra chu ky co bi sai khong
    tampered_message = message + " bi sua"
    is_tampered_valid = verify(tampered_message, signature, public_key)

    end_time = time.perf_counter()

    print("\n========== KET QUA ==========")
    print("Thong diep:", message)
    print("SHA-256:", sha256_hex(message))
    print("\nKhoa rieng d:")
    print(short_hex(private_key, 64))
    print("\nKhoa cong khai Q = (x, y):")
    print("x =", short_hex(public_key[0], 64))
    print("y =", short_hex(public_key[1], 64))
    print("\nChu ky so (r, s):")
    print("r =", short_hex(signature[0], 64))
    print("s =", short_hex(signature[1], 64))
    print("\nXac minh chu ky voi thong diep goc:", "Hop le" if is_valid else "Khong hop le")
    print("Xac minh khi thong diep bi sua:", "Hop le" if is_tampered_valid else "Khong hop le")
    print("Thoi gian thuc thi: {:.6f} giay".format(end_time - start_time))


if __name__ == "__main__":
    main()
