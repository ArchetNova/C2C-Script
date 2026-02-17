import base64, re, hashlib
from Crypto.Cipher import AES

# 1) Read base64 ciphertext (IV||CT)
b64 = open("flag.txt.bunakencrypted", "rb").read().strip()
blob = base64.b64decode(b64)

iv, ct = blob[:16], blob[16:]

# 2) Key = SHA256("sulawesi")[:16]
key = hashlib.sha256(b"sulawesi").digest()[:16]

# 3) AES-CBC decrypt + PKCS7 unpad
pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
pad = pt[-1]
pt = pt[:-pad]  # remove padding

# 4) Extract flag (appears as ASCII inside zstd frame)
m = re.search(rb"C2C\{[ -~]+\}", pt)
print(m.group(0).decode() if m else "Flag not found")

