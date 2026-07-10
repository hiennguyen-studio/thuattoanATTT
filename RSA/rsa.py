
from math import gcd
# KIỂM TRA SỐ NGUYÊN TỐ
def is_prime(n: int) -> bool:
    if n < 2:
        return False

    if n == 2:
        return True

    if n % 2 == 0:
        return False

    i = 3
    while i * i <= n:
        if n % i == 0:
            return False
        i += 2

    return True


# EUCLID MỞ RỘNG
def extended_gcd(a: int, b: int):
    """
    Thuật toán Euclid mở rộng.
    Trả về bộ giá trị (g, x, y) sao cho:
    a*x + b*y = g = gcd(a, b)
    """
    if b == 0:
        return a, 1, 0

    g, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1

    return g, x, y


def mod_inverse(e: int, phi: int) -> int:
    """
    Tìm nghịch đảo modulo của e theo phi.
    Tức là tìm d sao cho:
    (d * e) mod phi = 1
    """
    g, x, _ = extended_gcd(e, phi)

    if g != 1:
        raise ValueError("Không tìm được nghịch đảo modulo vì e và phi không nguyên tố cùng nhau.")

    return x % phi

# SINH KHÓA RSA
def generate_keys(p: int, q: int):
    """
    Sinh khóa RSA từ hai số nguyên tố p và q.

    Public key  = (e, n)
    Private key = (d, n)
    """
    if not is_prime(p):
        raise ValueError("p không phải là số nguyên tố.")

    if not is_prime(q):
        raise ValueError("q không phải là số nguyên tố.")

    if p == q:
        raise ValueError("p và q phải là hai số nguyên tố khác nhau.")

    n = p * q
    phi = (p - 1) * (q - 1)

    # e thường được chọn là 65537.
    # Nếu không phù hợp với phi thì chọn e lẻ nhỏ hơn.
    e = 65537
    if gcd(e, phi) != 1:
        e = 3
        while e < phi and gcd(e, phi) != 1:
            e += 2

    d = mod_inverse(e, phi)

    public_key = (e, n)
    private_key = (d, n)

    return public_key, private_key, phi

# MÃ HÓA VÀ GIẢI MÃ SỐ

def encrypt_number(m: int, public_key):
    """
    Mã hóa một số nguyên m bằng khóa công khai.
    Công thức:
    c = m^e mod n
    """
    e, n = public_key

    if m < 0 or m >= n:
        raise ValueError("Bản rõ dạng số phải nằm trong khoảng từ 0 đến n - 1.")

    c = pow(m, e, n)
    return c


def decrypt_number(c: int, private_key):
    """
    Giải mã một số nguyên c bằng khóa riêng.
    Công thức:
    m = c^d mod n
    """
    d, n = private_key
    m = pow(c, d, n)
    return m


# MÃ HÓA VÀ GIẢI MÃ CHUỖI

def encrypt_text(plaintext: str, public_key):
    """
    Mã hóa chuỗi văn bản.
    Mỗi ký tự được chuyển thành mã Unicode rồi mã hóa bằng RSA.
    """
    encrypted = []

    for ch in plaintext:
        m = ord(ch)
        c = encrypt_number(m, public_key)
        encrypted.append(c)

    return encrypted


def decrypt_text(cipher_list, private_key):
    """
    Giải mã danh sách số nguyên về lại chuỗi văn bản.
    """
    chars = []

    for c in cipher_list:
        m = decrypt_number(c, private_key)
        chars.append(chr(m))

    return "".join(chars)


def main():
    try:
        p = int(input("Nhập số nguyên tố p: "))
        q = int(input("Nhập số nguyên tố q: "))

        public_key, private_key, phi = generate_keys(p, q)

        e, n = public_key
        d, _ = private_key

        print("\n===== THÔNG TIN KHÓA RSA =====")
        print(f"p = {p}")
        print(f"q = {q}")
        print(f"n = p * q = {n}")
        print(f"φ(n) = (p - 1) * (q - 1) = {phi}")
        print(f"Public key  (e, n) = ({e}, {n})")
        print(f"Private key (d, n) = ({d}, {n})")

        print("\n===== MÃ HÓA VÀ GIẢI MÃ VĂN BẢN =====")
        plaintext = input("Nhập bản rõ cần mã hóa: ")

        ciphertext = encrypt_text(plaintext, public_key)
        decrypted_text = decrypt_text(ciphertext, private_key)

        print("\nBản rõ ban đầu:")
        print(plaintext)

        print("\nBản mã dạng danh sách số:")
        print(ciphertext)

        print("\nKết quả sau khi giải mã:")
        print(decrypted_text)

    except ValueError as error:
        print(f"\nLỗi: {error}")


if __name__ == "__main__":
    main()
