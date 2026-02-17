#!/usr/bin/env python3
# solve.py — full solver for "Capture The Flag (504 pts)"

import dis
import c2cext
import chall

DOMAIN = [ord(c) for c in "0123456789abcdef"]

def int_to_bytes(n: int) -> bytes:
    # chall's helper does minimal big-endian bytes
    return chall.x1III1III1I1II1I11II11111(n)

def conv(n: int) -> bytes:
    # chall's helper: int -> bytes (minimal)
    return chall.x1III1III1I1II1I11II11111(n)

def get_constants():
    consts = chall.main.__code__.co_consts

    # plaintext hex constant: 320 hex chars -> 160 bytes
    pt_hex = None
    for c in consts:
        if isinstance(c, str) and len(c) == 320 and set(c) <= set("0123456789abcdef"):
            pt_hex = c
            break
    if pt_hex is None:
        raise RuntimeError("Could not locate pt hex constant")

    # check_ct: tuple of 44 bytes objects, each 160 bytes
    check_ct = None
    for c in consts:
        if (
            isinstance(c, tuple)
            and len(c) == 44
            and isinstance(c[0], (bytes, bytearray))
            and len(c[0]) == 160
        ):
            check_ct = list(c)
            break
    if check_ct is None:
        raise RuntimeError("Could not locate check_ct constant")

    pt = bytes.fromhex(pt_hex)
    return pt, check_ct

SBOX = chall.xII1I11II11II1I1II11I1I1I

def g_byte(p, k0, k1, k2, k3):
    x = p

    # === translated + verified equivalent of chall.f2 per-byte logic ===
    a = (k0 | x)
    b = (k0 ^ x) ^ (k0 | x)
    x = a + 255 * b
    x &= 0xFF

    x = (x + k1) & 0xFF
    x = (x * (k2 | 1)) & 0xFF

    tA = ((~k3) | x) + x
    tB = (x | (x ^ k3) | (~k3))
    tC = 254 * tB
    tD = ~(x & k3)
    x = tA + tC + tD
    x &= 0xFF

    A = (k0 // 3) & 0xFF
    B = (k1 % 251) & 0xFF
    C = pow(k2, 3, 256)
    D = (((~k3) & 0xFF) + 1) & 0xFF  # (-k3) mod 256

    x = (x + A) & 0xFF
    x = (x ^ B) & 0xFF
    x = (x + C) & 0xFF
    x = (x ^ D) & 0xFF

    x2 = (272 * x + 16 * (~x)) & x
    x = x2 | (k0 & 0x0F)
    x &= 0xFF

    x = (~x) & 0xFF
    return SBOX[x]

def f2_fast(block: bytes, key: bytes) -> bytes:
    out = bytearray(8)
    for i in range(8):
        k0 = key[i]
        k1 = key[8 + (i & 3)]
        k2 = key[(i + 1) & 7]
        k3 = key[8 + ((i + 1) & 3)]
        out[i] = g_byte(block[i], k0, k1, k2, k3)
    return bytes(out)

def f3_fast(pt: bytes, key: bytes) -> bytes:
    out = bytearray()
    for off in range(0, len(pt), 8):
        out += f2_fast(pt[off:off+8], key)
    return bytes(out)

# Precompute plaintext columns (pt is fixed)
def solve_key_for_ct(pt: bytes, ct_bytes: bytes) -> bytes:
    P_cols = [[pt[8*b+i] for b in range(len(pt)//8)] for i in range(8)]
    C_cols = [[ct_bytes[8*b+i] for b in range(len(ct_bytes)//8)] for i in range(8)]

    def build_trans_for_i(i):
        pcol = P_cols[i]
        ccol = C_cols[i]
        trans = {}
        g = g_byte
        dom = DOMAIN

        for bcur in dom:
            for bnext in dom:
                pairs = []
                for ai in dom:
                    for aip1 in dom:
                        ok = True
                        for t in range(20):
                            if g(pcol[t], ai, bcur, aip1, bnext) != ccol[t]:
                                ok = False
                                break
                        if ok:
                            pairs.append((ai, aip1))
                if pairs:
                    trans[(bcur, bnext)] = pairs
        return trans

    trans = [build_trans_for_i(i) for i in range(8)]

    pairs01 = set(trans[0].keys()) & set(trans[4].keys())
    pairs12 = set(trans[1].keys()) & set(trans[5].keys())
    pairs23 = set(trans[2].keys()) & set(trans[6].keys())
    pairs30 = set(trans[3].keys()) & set(trans[7].keys())

    def pairmap(pairs):
        m = {}
        for x, y in pairs:
            m.setdefault(x, []).append(y)
        return m

    m01, m12, m23, m30 = map(pairmap, (pairs01, pairs12, pairs23, pairs30))

    b_solutions = []
    for b0, b1_list in m01.items():
        for b1 in b1_list:
            for b2 in m12.get(b1, []):
                for b3 in m23.get(b2, []):
                    if b0 in m30.get(b3, []):
                        b_solutions.append((b0, b1, b2, b3))

    if not b_solutions:
        raise RuntimeError("No b-solution found (unexpected)")

    for b0, b1, b2, b3 in b_solutions:
        b = [b0, b1, b2, b3]
        adj = []
        for i in range(8):
            bcur = b[i & 3]
            bnext = b[(i + 1) & 3]
            pairs = trans[i].get((bcur, bnext))
            if not pairs:
                break
            d = {}
            for ai, aip1 in pairs:
                d.setdefault(ai, []).append(aip1)
            adj.append(d)
        else:
            a = [None] * 8

            def dfs(pos):
                if pos == 7:
                    a7, a0 = a[7], a[0]
                    return (a7 in adj[7]) and (a0 in adj[7][a7])

                cur = a[pos]
                for nxt in adj[pos].get(cur, []):
                    a[pos+1] = nxt
                    if dfs(pos + 1):
                        return True
                a[pos+1] = None
                return False

            for a0 in adj[0].keys():
                a[0] = a0
                for a1 in adj[0][a0]:
                    a[1] = a1
                    if dfs(1):
                        key = bytearray(12)
                        key[0:8] = bytes(a)
                        key[8:12] = bytes([b0, b1, b2, b3])
                        return bytes(key)

    raise RuntimeError("No full key found (unexpected)")

def nextprime_int(n: int) -> int:
    return int.from_bytes(c2cext.xOOO0O0000O0O0O0O0OO00O0O(conv(n)), "big")

def xor_repeat(data: bytes, key: bytes) -> bytes:
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

def main():
    pt, check_ct = get_constants()

    # 1) recover all 44 hex-key chunks (each 12 ascii hex chars)
    key_chunks = []
    for idx, ct in enumerate(check_ct):
        k = solve_key_for_ct(pt, ct)
        # sanity check
        if f3_fast(pt, k) != ct:
            raise RuntimeError(f"verification failed at chunk {idx}")
        key_chunks.append(k)

    x_hex = b"".join(key_chunks)              # full hex-string bytes
    x_padded = bytes.fromhex(x_hex.decode())  # padded RSA ciphertext bytes

    # 2) remove trailing 'X' padding (0x58)
    padlen = 0
    while padlen < len(x_padded) and x_padded[-1 - padlen] == 0x58:
        padlen += 1
    c_bytes = x_padded[:-padlen] if padlen else x_padded
    c = int.from_bytes(c_bytes, "big")

    # 3) RSA decrypt (p,q derived from c2cext just like the challenge)
    e = 65537
    p = nextprime_int(c2cext.x00OOO000OOOO00OOO000OO0O())
    q = nextprime_int(c2cext.x000O000000O00O0O000OO00O())
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    m = pow(c, d, n)
    m_bytes = int_to_bytes(m)

    # 4) un-xor to get the flag
    xor_key = chall.xIII11II1I1III1111111II1I
    flag = xor_repeat(m_bytes, xor_key)
    print(flag.decode(errors="replace"))

if __name__ == "__main__":
    main()

