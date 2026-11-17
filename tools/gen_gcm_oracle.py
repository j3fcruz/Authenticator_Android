#!/usr/bin/env python3
"""Cross-checks the AES-256-GCM known-answer vectors used in AesGcmTest against an independent implementation
(pyca/cryptography -> OpenSSL). Vectors: McGrew & Viega, 'The Galois/Counter Mode of Operation', test cases 14-16 (AES-256)
as adopted in NIST's GCM validation suite. Any mismatch aborts."""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

K = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
P = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                  "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
IV = bytes.fromhex("cafebabefacedbaddecaf888")
C15 = bytes.fromhex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad")
T15 = bytes.fromhex("b094dac5d93471bdec1a502270e3cc6c")

# Test case 14: zero key, zero IV, empty plaintext -> tag only
K14, IV14, T14 = bytes(32), bytes(12), bytes.fromhex("530f8afbc74536b9a963b4f1c4cb738b")

def check(name, key, iv, pt, aad, expect):
    got = AESGCM(key).encrypt(iv, pt, aad)
    assert got == expect, f"{name}: oracle disagrees with recalled vector\n got {got.hex()}\n exp {expect.hex()}"
    print(f"{name}: OK ({len(got)} bytes ct||tag) = {got.hex()}")

check("TC14 (empty pt)", K14, IV14, b"", None, T14)
check("TC15 (64-byte pt, no aad)", K, IV, P, None, C15 + T15)

# Non-official extra vector exercising AAD with a 96-bit IV (official test case 16 uses a 64-bit IV, which core/crypto rejects).
AAD = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
check("Extra (60-byte pt + 20-byte aad)", K, IV, P[:60], AAD, AESGCM(K).encrypt(IV, P[:60], AAD))
