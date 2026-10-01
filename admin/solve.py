import hashlib
import json
import sys

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

IV = bytes.fromhex("911e3fb1b206ae38571d0a17124063b3")
CURVE_ORDER_N = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

def aes_decrypt(key, iv, data):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(data), 16)

def load_record(path, key):
    with open(path, "rb") as f:
        raw = aes_decrypt(key, IV, f.read())
    obj = json.loads(raw.decode())
    return obj["msg"].encode(), int(obj["r"], 16), int(obj["s"], 16)

def main():
    if len(sys.argv) != 5:
        print("usage: solve.py <runtime_key_hex> <record_a.enc> <record_b.enc> <flag.enc>")
        sys.exit(1)

    key = bytes.fromhex(sys.argv[1])
    msg_a, r_a, s_a = load_record(sys.argv[2], key)
    msg_b, r_b, s_b = load_record(sys.argv[3], key)

    if r_a != r_b:
        print("records do not share r, nonce reuse not present")
        sys.exit(1)

    r = r_a
    n = CURVE_ORDER_N
    h_a = int.from_bytes(hashlib.sha256(msg_a).digest(), "big") % n
    h_b = int.from_bytes(hashlib.sha256(msg_b).digest(), "big") % n

    k = ((h_a - h_b) * pow((s_a - s_b) % n, -1, n)) % n
    d = ((s_a * k - h_a) * pow(r, -1, n)) % n

    flag_key = hashlib.sha256(d.to_bytes(32, "big")).digest()[:16]

    with open(sys.argv[4], "rb") as f:
        flag_ct = f.read()

    flag = aes_decrypt(flag_key, IV, flag_ct)
    print(flag.decode())

if __name__ == "__main__":
    main()
