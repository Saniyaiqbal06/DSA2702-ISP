import hashlib, hmac, secrets
def xor_stream(key, nonce, data):
    stream = b"".join(
        hmac.new(key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        for i in range((len(data) + 31) // 32)
    )
    return bytes(a ^ b for a, b in zip(data, stream))
def encrypt(key, nonce, pt, aad):
    ct = xor_stream(key, nonce, pt)
    tag = hmac.new(key, nonce + aad + ct, hashlib.sha256).digest()[:16]
    return ct + tag
def decrypt(key, nonce, payload, aad):
    ct, tag = payload[:-16], payload[-16:]
    if not hmac.compare_digest(tag, hmac.new(key, nonce + aad + ct, hashlib.sha256).digest()[:16]):
        raise ValueError("InvalidTag")
    return xor_stream(key, nonce, ct)
key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
aad, pt = b"header-v1", b"Confidential quarterly report"
out = encrypt(key, nonce, pt, aad)
print("Key size :", len(key) * 8, "bits")
print("Encrypted:", out.hex()[:40] + "...", f"({len(out)} bytes)")
print("Decrypted:", decrypt(key, nonce, out, aad).decode())
bad = bytearray(out); bad[0] ^= 1
try:
    decrypt(key, nonce, bytes(bad), aad)
except ValueError:
    print("Tampered : REJECTED")
