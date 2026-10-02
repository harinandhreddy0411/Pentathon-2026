import hashlib
import json
import os
import sys

from ecdsa import SigningKey, NIST256p
from ecdsa.util import sigencode_strings
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

K_RUNTIME = bytes.fromhex("88af69698b38bc64c3076610e429236b")
IV = bytes.fromhex("911e3fb1b206ae38571d0a17124063b3")

FLAG = b"pentathon{sh4r3d_n0nc3_l34k5_th3_k3y}"

OUT_DIR = sys.argv[1] if len(sys.argv) > 1 else "assets_out"

def aes_encrypt(key, iv, data):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(data, 16))

def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    sk = SigningKey.generate(curve=NIST256p)
    n = sk.curve.generator.order()
    d = sk.privkey.secret_multiplier

    k_fixed = int.from_bytes(hashlib.sha256(b"trustedzone-session-nonce").digest(), "big") % n

    msg_a = b"device=Pixel-7-EMU;status=trusted;seq=0041"
    msg_b = b"device=Pixel-7-EMU;status=trusted;seq=0042"

    sig_a = sk.sign_digest(hashlib.sha256(msg_a).digest(), k=k_fixed, sigencode=sigencode_strings)
    sig_b = sk.sign_digest(hashlib.sha256(msg_b).digest(), k=k_fixed, sigencode=sigencode_strings)

    r_a, s_a = sig_a
    r_b, s_b = sig_b

    record_a = {
        "msg": msg_a.decode(),
        "r": r_a.hex(),
        "s": s_a.hex(),
    }
    record_b = {
        "msg": msg_b.decode(),
        "r": r_b.hex(),
        "s": s_b.hex(),
    }

    enc_a = aes_encrypt(K_RUNTIME, IV, json.dumps(record_a).encode())
    enc_b = aes_encrypt(K_RUNTIME, IV, json.dumps(record_b).encode())

    with open(os.path.join(OUT_DIR, "record_a.enc"), "wb") as f:
        f.write(enc_a)
    with open(os.path.join(OUT_DIR, "record_b.enc"), "wb") as f:
        f.write(enc_b)

    d_bytes = d.to_bytes(32, "big")
    flag_key = hashlib.sha256(d_bytes).digest()[:16]
    enc_flag = aes_encrypt(flag_key, IV, FLAG)

    with open(os.path.join(OUT_DIR, "flag.enc"), "wb") as f:
        f.write(enc_flag)

    with open(os.path.join(OUT_DIR, "author_secrets.json"), "w") as f:
        json.dump({
            "private_key_d_hex": hex(d),
            "public_key_x_hex": hex(sk.verifying_key.pubkey.point.x()),
            "public_key_y_hex": hex(sk.verifying_key.pubkey.point.y()),
            "k_fixed_hex": hex(k_fixed),
            "curve_order_n_hex": hex(n),
            "flag": FLAG.decode(),
        }, f, indent=2)

    print("wrote", OUT_DIR)
    print("flag:", FLAG.decode())

if __name__ == "__main__":
    main()
