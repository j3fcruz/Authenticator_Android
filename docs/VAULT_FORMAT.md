# PatronHubDevs Authenticator — sealed vault file, version 1

The vault store holds exactly one opaque, already-encrypted byte string. Big-endian.

```
"PHDVAULT" (8) | u16 version=1 | vaultId (16 random) | u64 revision (>=1) | u8 slotCount (1..4)
slot*  : u8 type | slotId (16 random) | [type 1 only: u32 memKiB, u32 iterations, u32 parallelism, u8 saltLen (16..64), salt]
         | u16 wrappedLen (1..512) | wrapped DEK
nonce (12) | u32 ciphertextLen (16 .. 16 MiB+16) | AES-256-GCM(DEK, payload)   <- AAD = every byte before the nonce
```

* **Key hierarchy.** A random 256-bit **DEK** encrypts the payload. Each slot wraps the DEK under a different **KEK**.
  * type 1 `PASSWORD` (PIN/passphrase): KEK = Argon2id(password, salt, m, t, p) → `nonce(12) ‖ AES-256-GCM(KEK, DEK)` (60 bytes).
  * type 2 `EXTERNAL`: opaque blob produced by a `KeyWrapper` (Phase 3: Android Keystore, optionally biometric-bound).
  * Slot AAD = `"PHDVSLOT" | version | vaultId | slot header` — a slot cannot be moved to another vault or have its KDF parameters edited.
* **Payload AAD** covers the header, all slots (including wrapped keys) and the revision → any header edit, slot swap or revision change is detected.
* **Revision** increases by exactly one per write. Stores reject stale or skipping writes (`VaultConflictException`); the app should additionally
  remember the highest revision it has seen in tamper-resistant storage to detect whole-file rollback (Phase 3).
* **Fresh nonce** for every save (random 96-bit; one DEK per credential rotation, far below 2^32 saves).
* **Payload** (plaintext, only ever an input to encryption; also the backup payload): `"PHDE" | u16 1 | u32 count | entries` — see `PayloadCodec`.
* **Parser rules:** strict bounds checking, no allocation from unvalidated lengths, Argon2id cost limits enforced before any KDF work.
* **Credential rotation** installs a fresh DEK and rebuilds the slots, so a previously known PIN/key cannot decrypt later revisions.
