# sha256.py

MASK_32 = 0xFFFFFFFF # Giới hạn kết quả trong phạm vi 32 bit
#8 giá trị băm khởi tạo của SHA-256
H_INIT = [
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19,
]
#danh sách 64 hằng vòng số. Mõi vòng xử lý SHA-256 sử dụng 1 giá trị k[i].Danh sách này được quy cố định trong thuật toán.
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

#hàm dùng để thực hiện phép xoay vòng phải (rotate right) và đưa các bit bị đẩy ra về phía bên trái.
def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK_32

#hàm dùng để thực hiện phép dịch phải (shift right) x đi n bit. Khác với xoay phải, các bit bị đẩy ra sẽ bị loại bỏ.
def shr(x, n):
    return x >> n

#hàm lựa chọn. Nếu bit của x bằng 1 thì chọn bit của y, nếu bit của x bằng 0 thì chọn bit của z.
def ch(x, y, z):
    return (x & y) ^ ((~x) & z)

#hàm đa số. Kết quả tại mỗi vị trí bit là giá trị xuất hiện nhiều hơn trong ba bit tương ứng của x, y, z.
def maj(x, y, z):
    return (x & y) ^ (x & z) ^ (y & z)

#Hàm thực hiện ba phép xoay phải rồi XOR kết quả lại. Hàm này được dùng trong 64 vòng nén.
def big_sigma0(x):
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)

#Hàm thực hiện các phép xoay phải và XOR. Hàm này tác động lên biến e trong mỗi vòng xử lý.
def big_sigma1(x):
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)

#Hàm được dùng khi mở rộng lịch biểu thông điệp từ W16 đến W63.
def small_sigma0(x):
    return rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3)

#Hàm cũng được dùng trong quá trình tạo lịch biểu thông điệp.
def small_sigma1(x):
    return rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10)

#Khai báo hàm padding, nhận vào thông điệp ở dạng byte.
def padding(message_bytes):
    original_length = len(message_bytes) * 8 #tính độ dài ban đầu của thông điệp theo đơn vị bit

    message_bytes += b"\x80" #Thêm bit 1 vào cuối thông điệp. Trong byte, 0x80 tương ứng với 10000000.

    while len(message_bytes) % 64 != 56:#--Thêm các byte 0x00 cho đến khi độ dài thông điệp còn thiếu 8 byte để đạt bội số của 64 byte.
        message_bytes += b"\x00"        #8 byte cuối này sẽ dùng để lưu độ dài ban đầu của thông điệp.
    
    
    message_bytes += original_length.to_bytes(8, byteorder="big") #Chuyển độ dài ban đầu thành 8 byte theo thứ tự big-endian và thêm vào cuối thông điệp.
    return message_bytes #Trả về thông điệp sau khi padding. Lúc này độ dài thông điệp là bội số của 64 byte, tức 512 bit.

#Khai báo hàm tạo lịch biểu thông điệp cho một khối 512 bit.
def create_message_schedule(block):
    W = [] #tạo danh sách rỗng để lưu trữ lịch biểu thông điệp W[0..63]
#Duyệt qua khối dữ liệu, mỗi lần lấy 4 byte.
    for i in range(0, 64, 4):
        word = int.from_bytes(block[i:i + 4], byteorder="big")#Chuyển 4 byte thành một số nguyên 32 bit theo thứ tự big-endian.
        W.append(word)#Thêm từ 32 bit vừa tạo vào danh sách W.
#Bắt đầu mở rộng từ W16 đến W63.
    #Tính giá trị Wi dựa trên các từ trước đó theo công thức SHA-256. & MASK_32 bảo đảm kết quả chỉ còn 32 bit.
    for i in range(16, 64):
        value = (
            small_sigma1(W[i - 2])
            + W[i - 7]
            + small_sigma0(W[i - 15])
            + W[i - 16]
        ) & MASK_32
    
        W.append(value) #Thêm từ mới vào lịch biểu thông điệp.

    return W #Trả về danh sách 64 từ W0 đến W63.

#Khai báo hàm xử lý một khối 512 bit.
def process_block(block, hash_values):
    W = create_message_schedule(block) #Tạo lịch biểu thông điệp cho khối hiện tại.

    a, b, c, d, e, f, g, h = hash_values #Gán tám giá trị băm hiện tại vào tám biến làm việc.
#Thực hiện 64 vòng xử lý.
    for i in range(64):
        #tính giá trị T1 / T1 kết hợp biến h, hàm Σ1(e), hàm Ch(e,f,g), hằng số vòng K[i] và từ thông điệp W[i].
        T1 = (
            h
            + big_sigma1(e)
            + ch(e, f, g)
            + K[i]
            + W[i]
        ) & MASK_32
        #Tính giá trị tạm T2./T2 kết hợp hàm Σ0(a) và hàm đa số Maj(a,b,c).
        T2 = (
            big_sigma0(a)
            + maj(a, b, c)
        ) & MASK_32
        #Dịch chuyển các biến làm việc sang vị trí tiếp theo.
        h = g
        g = f
        f = e
        e = (d + T1) & MASK_32 #Cập nhật biến e bằng d + T1, sau đó giới hạn trong 32 bit.
        #Tiếp tục dịch chuyển các biến làm việc.
        d = c
        c = b
        b = a
        a = (T1 + T2) & MASK_32 #Cập nhật biến a bằng tổng T1 + T2, sau đó giới hạn trong 32 bit.
#Sau 64 vòng, cộng tám biến làm việc vào tám giá trị băm hiện tại. Đây là bước cập nhật trạng thái băm sau khi xử lý một khối.
    hash_values[0] = (hash_values[0] + a) & MASK_32
    hash_values[1] = (hash_values[1] + b) & MASK_32
    hash_values[2] = (hash_values[2] + c) & MASK_32
    hash_values[3] = (hash_values[3] + d) & MASK_32
    hash_values[4] = (hash_values[4] + e) & MASK_32
    hash_values[5] = (hash_values[5] + f) & MASK_32
    hash_values[6] = (hash_values[6] + g) & MASK_32
    hash_values[7] = (hash_values[7] + h) & MASK_32

    return hash_values #Trả về giá trị băm trung gian mới.

#Khai báo hàm chính để tính SHA-256 của một chuỗi ký tự.
def sha256(message):
    message_bytes = message.encode("utf-8")#Chuyển chuỗi đầu vào sang byte theo mã UTF-8.
    padded_message = padding(message_bytes)#Thực hiện padding thông điệp.

    hash_values = H_INIT.copy()#Sao chép tám giá trị khởi tạo để bắt đầu quá trình băm.
#Duyệt qua thông điệp đã padding, mỗi lần lấy một khối 64 byte.
    for i in range(0, len(padded_message), 64):
        block = padded_message[i:i + 64]#Lấy khối dữ liệu hiện tại.
        hash_values = process_block(block, hash_values)#Xử lý khối hiện tại và cập nhật giá trị băm trung gian.

    result = "" #Tạo chuỗi rỗng để lưu kết quả hexadecimal.
#Chuyển từng giá trị 32 bit thành chuỗi hexadecimal 8 ký tự rồi nối lại.
    for value in hash_values:
        result += f"{value:08x}"

    return result ##Trả về giá trị băm SHA-256 cuối cùng gồm 64 ký tự hexadecimal.


def main():
    print("CHUONG TRINH BAM SHA-256")
    print("-----------------------------------")

    message = input("Nhap thong diep: ")#Người dùng nhập thông điệp cần băm

    digest = sha256(message) #Gọi hàm sha256 để tính giá trị băm của thông điệp.
#In kết quả băm
    print("\nThong diep:", message)
    print("SHA-256:", digest)
    print("Do dai ket qua:", len(digest), "ky tu hexadecimal")


if __name__ == "__main__":
    main()