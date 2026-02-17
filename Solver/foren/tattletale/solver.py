#!/usr/bin/env python3
import argparse
import hashlib
import marshal
import re
import struct
import sys
import types
import zlib
from dataclasses import dataclass

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"

# ---------- PyInstaller (onefile) minimal extractor ----------
@dataclass
class TocEntry:
    pos: int
    clen: int
    ulen: int
    cflag: int
    typ: int
    name: str

def parse_pyinstaller_cookie(blob: bytes):
    idx = blob.rfind(MAGIC)
    if idx < 0:
        raise ValueError("PyInstaller cookie magic not found")

    # cookie: magic[8] + pkglen + toc_offset + toc_len + pyver (big-endian) + pylibname[64]
    cookie = blob[idx:idx+88]
    if len(cookie) < 88:
        raise ValueError("Truncated cookie")

    pkglen, toc_offset, toc_len, pyver = struct.unpack(">IIII", cookie[8:24])
    pylibname = cookie[24:88].split(b"\x00", 1)[0].decode("utf-8", "replace")

    cookie_end = idx + 88
    archive_start = cookie_end - pkglen
    toc_start = archive_start + toc_offset
    return {
        "cookie_pos": idx,
        "cookie_end": cookie_end,
        "pkglen": pkglen,
        "archive_start": archive_start,
        "toc_start": toc_start,
        "toc_len": toc_len,
        "pyver": pyver,
        "pylibname": pylibname,
    }

def parse_carchive_toc(blob: bytes, toc_start: int, toc_len: int):
    toc_blob = blob[toc_start:toc_start+toc_len]
    entries = []
    i = 0
    while i + 4 <= len(toc_blob):
        entrylen = struct.unpack(">I", toc_blob[i:i+4])[0]
        if entrylen == 0:
            break
        chunk = toc_blob[i:i+entrylen]
        if len(chunk) < entrylen or entrylen < 18:
            break

        pos, clen, ulen = struct.unpack(">III", chunk[4:16])
        cflag = chunk[16]
        typ = chunk[17]
        name = chunk[18:entrylen].split(b"\x00", 1)[0].decode("utf-8", "replace")
        entries.append(TocEntry(pos, clen, ulen, cflag, typ, name))
        i += entrylen
    return entries

def extract_entry(blob: bytes, archive_start: int, ent: TocEntry) -> bytes:
    raw = blob[archive_start + ent.pos : archive_start + ent.pos + ent.clen]
    if ent.cflag == 1:
        try:
            return zlib.decompress(raw)
        except zlib.error:
            return zlib.decompress(raw, -15)
    return raw

def extract_serizawa_format(exe_path: str):
    exe = open(exe_path, "rb").read()
    c = parse_pyinstaller_cookie(exe)
    toc = parse_carchive_toc(exe, c["toc_start"], c["toc_len"])

    target = next((e for e in toc if e.name == "serizawa"), None)
    if not target:
        raise ValueError("Could not find embedded 'serizawa' script in PyInstaller archive")

    payload = extract_entry(exe, c["archive_start"], target)
    codeobj = marshal.loads(payload)  # marshaled code object

    # Find likely struct format (e.g. "QQHHi") in constants
    fmt = None
    for k in codeobj.co_consts:
        if isinstance(k, str) and re.fullmatch(r"[xcbB\?hHiIlLqQnNefdspP]+", k):
            try:
                if struct.calcsize(k) in (16, 24, 32):
                    fmt = k
                    break
            except struct.error:
                pass

    return fmt or "QQHHi"

# ---------- Keystroke reconstruction ----------
KEYMAP = {
    2: ('1','!'), 3: ('2','@'), 4: ('3','#'), 5: ('4','$'), 6: ('5','%'),
    7: ('6','^'), 8: ('7','&'), 9: ('8','*'), 10: ('9','('), 11: ('0',')'),
    12: ('-','_'), 13: ('=','+'),

    16: ('q','Q'), 17: ('w','W'), 18: ('e','E'), 19: ('r','R'), 20: ('t','T'),
    21: ('y','Y'), 22: ('u','U'), 23: ('i','I'), 24: ('o','O'), 25: ('p','P'),

    30: ('a','A'), 31: ('s','S'), 32: ('d','D'), 33: ('f','F'), 34: ('g','G'),
    35: ('h','H'), 36: ('j','J'), 37: ('k','K'), 38: ('l','L'),

    44: ('z','Z'), 45: ('x','X'), 46: ('c','C'), 47: ('v','V'), 48: ('b','B'),
    49: ('n','N'), 50: ('m','M'),

    26: ('[','{'), 27: (']','}'), 43: ('\\','|'),
    39: (';',':'), 40: ("'",'"'), 41: ('`','~'),
    51: (',','<'), 52: ('.','>'), 53: ('/','?'),

    57: (' ',' '),
    15: ('\t','\t'),
    28: ('\n','\n'),
}
SHIFT_CODES = {42, 54}
CAPS_CODE = 58
BACKSPACE = 14

def read_input_events(path: str, fmt: str):
    rec_fmt = "<" + fmt
    rec_sz = struct.calcsize(rec_fmt)
    buf = open(path, "rb").read()
    if len(buf) % rec_sz != 0:
        raise ValueError(f"{path} size is not a multiple of input_event size ({rec_sz}). Wrong format?")
    out = []
    for i in range(0, len(buf), rec_sz):
        sec, usec, typ, code, val = struct.unpack(rec_fmt, buf[i:i+rec_sz])
        out.append((sec, usec, typ, code, val))
    return out

def decode_keystrokes(events):
    out = []
    shift = False
    caps = False
    for sec, usec, typ, code, val in events:
        if typ != 1:
            continue

        if code in SHIFT_CODES:
            if val == 1:
                shift = True
            elif val == 0:
                shift = False
            continue

        if code == CAPS_CODE and val == 1:
            caps = not caps
            continue

        if val != 1:
            continue

        if code == BACKSPACE:
            if out:
                out.pop()
            continue

        if code in KEYMAP:
            base, sh = KEYMAP[code]
            if base.isalpha():
                ch = sh if (shift ^ caps) else base
            else:
                ch = sh if shift else base
            out.append(ch)
        else:
            out.append(f"<{code}>")

    return "".join(out)

# ---------- OpenSSL enc compatible decrypt (Salted__) ----------
def evp_bytes_to_key(password: bytes, salt: bytes, key_len: int, iv_len: int, digest_name: str = "sha256"):
    d = b""
    prev = b""
    while len(d) < (key_len + iv_len):
        h = hashlib.new(digest_name)
        h.update(prev + password + salt)
        prev = h.digest()
        d += prev
    return d[:key_len], d[key_len:key_len+iv_len]

def openssl_decrypt_salted(enc_path: str, password: str) -> bytes:
    blob = open(enc_path, "rb").read()
    if not blob.startswith(b"Salted__"):
        raise ValueError("Encrypted file does not start with OpenSSL 'Salted__' header")
    salt = blob[8:16]
    ct = blob[16:]

    # Prefer pure-python AES via cryptography; fallback to system openssl if missing.
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.backends import default_backend
        have_crypto = True
    except Exception:
        have_crypto = False

    if not have_crypto:
        import subprocess, tempfile, os
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tmp_out = tf.name
        try:
            cmd = ["openssl", "enc", "-d", "-aes-256-cbc", "-salt", "-pass", f"pass:{password}",
                   "-in", enc_path, "-out", tmp_out]
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if r.returncode != 0:
                raise RuntimeError("OpenSSL decryption failed")
            return open(tmp_out, "rb").read()
        finally:
            try:
                os.unlink(tmp_out)
            except OSError:
                pass

    # OpenSSL 3 `enc` defaults to SHA-256 for EVP_BytesToKey unless -md is specified.
    for digest_name in ("sha256", "md5"):
        key, iv = evp_bytes_to_key(password.encode(), salt, 32, 16, digest_name=digest_name)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        dec = cipher.decryptor().update(ct) + cipher.decryptor().finalize()

        pad = dec[-1]
        if 1 <= pad <= 16 and dec[-pad:] == bytes([pad]) * pad:
            dec2 = dec[:-pad]
        else:
            dec2 = dec

        # Heuristic: expected plaintext begins like "0000000 ..."
        if len(dec2) >= 7 and dec2[:7].isdigit():
            return dec2

    return dec2

# ---------- Reverse `od` output (default octal, 2-byte words) ----------
_oct_re = re.compile(r"^[0-7]+$")
def od_octal_to_bytes(od_text: str) -> bytes:
    out = bytearray()
    for line in od_text.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        if len(parts) == 1 and _oct_re.match(parts[0]):
            continue
        if not _oct_re.match(parts[0]):
            continue

        for tok in parts[1:]:
            if not _oct_re.match(tok):
                continue
            val = int(tok, 8)
            out.append(val & 0xff)
            out.append((val >> 8) & 0xff)
    return bytes(out)

def main():
    ap = argparse.ArgumentParser(description="Solve Tattletale -> C2C{...}")
    ap.add_argument("--exe", default="serizawa", help="Path to serizawa (PyInstaller ELF)")
    ap.add_argument("--cron", default="cron.aseng", help="Path to cron.aseng (raw input_event log)")
    ap.add_argument("--enc", default="whatisthis.enc", help="Path to whatisthis.enc (OpenSSL Salted__ encrypted)")
    ap.add_argument("--show-typed", action="store_true", help="Print reconstructed terminal session")
    args = ap.parse_args()

    fmt = extract_serizawa_format(args.exe)
    events = read_input_events(args.cron, fmt)
    typed = decode_keystrokes(events)

    if args.show_typed:
        print("=== reconstructed typed session ===")
        print(typed)
        print("=== end ===")

    m = re.search(r"-pass\s+pass:([^\s]+)", typed)
    if not m:
        raise SystemExit("Could not find OpenSSL password in reconstructed keystrokes")
    password = m.group(1)

    decrypted = openssl_decrypt_salted(args.enc, password)
    od_text = decrypted.decode("ascii", errors="replace")

    env_bytes = od_octal_to_bytes(od_text)
    env_text = env_bytes.decode("utf-8", errors="replace")

    flag_m = re.search(r"C2C\{[^}]+\}", env_text)
    if not flag_m:
        raise SystemExit("Flag not found in decrypted env text")

    print(flag_m.group(0))

if __name__ == "__main__":
    main()

