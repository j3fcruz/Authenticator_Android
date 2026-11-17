# PatronHubDevs Authenticator — encrypted backup format, version 1

Binary, big-endian. One file = one encrypted payload (the vault serialisation arrives in Phase 2; at this
layer the payload is an opaque byte string, at most 16 MiB).

| Offset | Size | Field | Value / rule |
|-------:|-----:|-------|--------------|
| 0 | 8 | magic | ASCII `PHDABKUP` |
| 8 | 2 | format version | `1` (anything else → `UNSUPPORTED_VERSION`) |
| 10 | 1 | KDF id | `1` = Argon2id |
| 11 | 1 | Argon2 version | `0x13` (v1.3) |
| 12 | 4 | memory (KiB) | validated against limits |
| 16 | 4 | iterations (t) | validated against limits |
| 20 | 4 | parallelism (p) | validated against limits, and `memory ≥ 8·p` |
| 24 | 1 | salt length *S* | 16 … 64 |
| 25 | S | salt | random, fresh per backup |
| 25+S | 1 | cipher id | `1` = AES-256-GCM |
| 26+S | 1 | nonce length | `12` |
| 27+S | 12 | nonce | random, fresh per backup |
| 39+S | 4 | ciphertext length *C* | 16 … 16 MiB + 16 (includes the 16-byte GCM tag) |
| 43+S | C | ciphertext ‖ tag | AES-256-GCM |

The file must end exactly after the ciphertext (trailing bytes → `MALFORMED`).

## Cryptography

* Key = `Argon2id(password, salt, m, t, p, outLen = 32)`; password = NFKC-normalised, UTF-8 encoded (lone surrogates rejected).
* Cipher = AES-256-GCM, 96-bit nonce, 128-bit tag.
* **AAD = bytes `[0, 27+S)`** — everything from the magic through the nonce-length byte. The nonce itself is bound by GCM; the
  ciphertext length is bound implicitly. Consequently the version, KDF/cipher ids, cost parameters and salt cannot be altered
  without detection (and altering salt/cost parameters also changes the derived key).
* A fresh salt (hence a fresh key) and a fresh nonce are generated for every backup, so a (key, nonce) pair is never reused.

## Parser rules (untrusted input)

1. Magic and version are checked first; header fields are validated **before** any expensive KDF work.
2. Cost parameters outside the caller's `Argon2idLimits` (default: m 19 MiB … 128 MiB, t 2 … 10, p 1 … 8) are rejected —
   upper bounds stop memory/CPU exhaustion by a crafted file, lower bounds stop downgrade to a weak KDF.
3. AES-GCM cannot distinguish a wrong password from tampering; both surface as `WRONG_PASSWORD_OR_TAMPERED`.

## Versioning

Any change to the layout or algorithms increments the version; readers must refuse versions they do not know.
Independent implementation used to cross-check this spec: `tools/gen_backup_fixture.py` (Python: argon2-cffi + pyca/cryptography).
