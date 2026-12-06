# Sealing format v2: hybrid sealing

Hybrid sealing locks a copy of a key with X-Wing (X25519 plus ML-KEM-768) instead of X25519 alone. Breaking it takes breaking both. This page freezes the bytes, the records, and the rules. Once a build writes these records, every later build must read them, so nothing here changes. A new construction takes a new suite byte.

Code: [`src/crypto/hybrid_seal.rs`](src/crypto/hybrid_seal.rs), and `packages/cojson/src/crypto/crypto.ts` for the key derivation. Vectors: [`data/hybrid-seal-vectors.json`](data/hybrid-seal-vectors.json).

## Primitives

| Part | Choice |
| --- | --- |
| KEM | X-Wing, as in draft-connolly-cfrg-xwing-kem: ML-KEM-768 and X25519. The `x-wing` crate, checked against the draft's vectors in [`data/x-wing-test-vectors.json`](data/x-wing-test-vectors.json). Decapsulation rejects a non-contributory X25519 share. |
| Box | XSalsa20-Poly1305, as today's seals use. |
| Box key | BLAKE3 in key derivation mode. |
| Nonce | The first 24 bytes of BLAKE3 over the nonce material, as today: the stable JSON of `{ in: <CoValue ID>, tx: <transaction ID> }`. |

## Suites

| Byte | Meaning |
| --- | --- |
| `0x01` | X-Wing with XSalsa20-Poly1305. |

Any other byte fails to open.

## A sealed value

```
suite (1 byte) || X-Wing ciphertext (1120 bytes) || XSalsa20-Poly1305 box (message + 16-byte tag)
```

## The box key

The box key is BLAKE3 `derive_key` with one of two contexts, over fields of fixed length in this order.

**To a member**, context `cojson 2026-12-05 hybrid seal to member box key`:

| Field | Bytes |
| --- | --- |
| suite | 1 |
| X-Wing shared key | 32 |
| X25519 shared secret of the sender's and the recipient's sealer keys | 32 |
| X-Wing ciphertext | 1120 |
| sender's X25519 public key | 32 |
| recipient's X25519 public key | 32 |
| recipient's X-Wing public key | 1216 |

The X25519 shared secret is today's sender proof. Only the sender and the recipient can compute it, so a forger who can sign still has to break X25519, as with a classic seal. The reader takes the sender's sealer key from the transaction's author, as today.

**To a group's hybrid key**, context `cojson 2026-12-05 hybrid seal to group box key`, with no sender, like today's `sealForGroup`:

| Field | Bytes |
| --- | --- |
| suite | 1 |
| X-Wing shared key | 32 |
| X-Wing ciphertext | 1120 |
| recipient's X-Wing public key | 1216 |

## Keys

An X-Wing key pair comes from a 32-byte seed.

- **An account or agent:** `BLAKE3("hybridSealer" || signer secret || sealer secret)`, with each secret's 32 raw bytes. Breaking Ed25519 or X25519 recovers neither input: the signer secret is a seed the public signer key is only a hash of. Nothing new is stored or backed up.
- **A group:** `BLAKE3("groupHybridSealer" || read key secret)`, the read key secret as its `keySecret_z…` string. It is never derived from the group's X25519 sealer secret, which breaking X25519 recovers.

## Encodings

| Value | Form |
| --- | --- |
| A hybrid public key | `hybridSealer_U` and the 1216 bytes in base64url |
| Its short ID, for record names | `hybridSealer_z` and the first 16 bytes of its BLAKE3 hash in base58 |
| Sealed to a member | `hybridSealed_U` and the sealed value in base64url |
| Sealed to a group | `hybridSealedForGroup_U` and the sealed value in base64url |

## Records

| Record | Where | Value | Who may write it |
| --- | --- | --- | --- |
| `hybridSealer` | an account | the account's hybrid public key | the account |
| `groupHybridSealer` | a group | `<read key ID>@<hybrid public key>` for that read key | an admin or manager |
| `hybridSealerFor_<agent ID>` | a group | an invite agent's hybrid public key | an admin or manager |
| `<key ID>_hybridFor_<account or agent ID>` | a group or account | the key, sealed to that member | whoever may reveal keys today |
| `<key ID>_hybridSealedFor_<short ID>` | a group | the key, sealed to a parent group's hybrid key | whoever may reveal keys today |

A build from before v2 has no rule for these names and drops them as invalid. It reads everything else as before.

## Rules

- **Every build reads both.** It tries the hybrid copy first, then the classic one.
- **Every account publishes `hybridSealer`** when it is created, and the first time it loads without one.
- **Sealing mode** sits on the crypto provider. `classic`, the default, writes only classic seals, which every build opens. `hybrid` writes:
  - a hybrid copy to each member that published a hybrid key, and a classic copy to one that hasn't;
  - no copy of a new read key to a member without a hybrid key, so a key change leaves the read key under no classic lock;
  - a key sealed to a parent group's hybrid key when the writer doesn't hold the parent's current read key and the parent's `groupHybridSealer` is for that key. Without such a sealer, a writer who isn't a member of the parent seals to its classic sealer when extending it, and a key change leaves the parent without a copy, as in classic mode;
  - `groupHybridSealer` on a new group and on each key change.
- **An invite made in hybrid mode** publishes its agent's hybrid key as `hybridSealerFor_<agent ID>`, written with the invite. The agent counts as a member with a hybrid key, so a key change seals the new read key to it and the invite still works after one.
- **Any other agent**, other than an account's own, has no hybrid key. That covers an invite made in classic mode or by a build from before v2. In hybrid mode it gets no copy of a new read key, so after a key change the invite no longer joins.
- **A moved group** is one whose current read key has no classic copy, nothing sealed to its classic sealer, a `groupHybridSealer` for that key, and each parent moved and holding it under that parent's current key. A group everyone can read counts as moved, and an account needs no `groupHybridSealer`. `RawGroup.isHybridSealed()` checks this from record names. `RawGroup.ensureHybridSealing()` moves a group in hybrid mode, for an admin or manager, once its parents have moved, and gives the current key and the write-only keys to each parent without the current key and to members who published a hybrid key since.
- **An account in hybrid mode** changes its own read key once, when it loads with a classic copy, and seals the new key to its own hybrid key.

## Test vectors

`data/hybrid-seal-vectors.json` holds one seal of each kind, made with fixed encapsulation randomness: recipient seed `07` × 32, sender X25519 secret `01` × 32, recipient X25519 secret `02` × 32, encapsulation randomness `2a` × 64. `hybrid_seal::tests::frozen_vectors` remakes and opens them, and the wasm and napi tests open them through each binding. The key derivation is frozen in `packages/cojson/src/tests/hybridSealing.test.ts`, on each backend.
