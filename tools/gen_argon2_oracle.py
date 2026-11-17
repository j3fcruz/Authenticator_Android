#!/usr/bin/env python3
"""Independent Argon2id oracle: libargon2 (reference C implementation) via argon2-cffi.
Password handling mirrors core/crypto: NFKC-normalise, then UTF-8. Output is pasted into Argon2idKdfTest."""
import unicodedata
from argon2.low_level import hash_secret_raw, Type

def derive(password: str, salt: bytes, m_kib: int, t: int, p: int, out_len: int = 32) -> str:
    pw = unicodedata.normalize("NFKC", password).encode("utf-8")
    return hash_secret_raw(pw, salt, time_cost=t, memory_cost=m_kib, parallelism=p,
                           hash_len=out_len, type=Type.ID, version=19).hex()

VECTORS = [
    ("V1_ascii_small",   "correct horse battery staple",              bytes(range(16)),      64,    2, 1),
    ("V2_nfkc",          "\ufb01nal-Pa\u0308sswo\u0308rd-1",          bytes(range(16, 32)),  64,    2, 1),
    ("V3_lanes",         "pa55w0rd-test",                             bytes(range(32)),      1024,  3, 4),
    ("V4_default_params","production-params-check",                   bytes(range(32, 48)),  65536, 3, 4),
]
if __name__ == "__main__":
    for name, pw, salt, m, t, p in VECTORS:
        print(f"{name}: m={m} t={t} p={p} salt={salt.hex()}\n  key={derive(pw, salt, m, t, p)}")
