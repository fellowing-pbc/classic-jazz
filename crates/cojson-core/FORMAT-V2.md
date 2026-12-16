# Format v2: sealing by suite, content by cipher

A suite is a number that fixes how a copy of a key is sealed. Suite 0 is the classic seal, X25519 alone. Suite 1 uses X-Wing (X25519 plus ML-KEM-768), so breaking it takes breaking both. This page freezes the bytes, the records, and the rules. Once a build writes these records, every later build must read them, so nothing here changes. A new construction takes a new suite number, and its own records.

The last section, [Content encryption](#content-encryption), freezes how transactions and keys are encrypted with a read key. Its cipher numbers are apart from the suite numbers.

Code: [`src/crypto/suite_seal.rs`](src/crypto/suite_seal.rs), `packages/cojson/src/crypto/sealingSuites.ts` for the numbers and record names, and `packages/cojson/src/crypto/crypto.ts` for the key derivation. Vectors: [`data/suite-1-seal-vectors.json`](data/suite-1-seal-vectors.json).

## Suites

| Suite | Byte | Meaning |
| --- | --- | --- |
| 0 | none | Classic: X25519 with XSalsa20-Poly1305. Its seals and records are the ones from before v2, and carry no number. |
| 1 | `0x01` | X-Wing with XSalsa20-Poly1305. |

A numbered suite is 1 to 255. Records write it in decimal, with no leading zero. A seal's first byte is its suite, and it matches the number in its record's name. A byte the build doesn't know fails to open.

The next sections, through Keys, are suite 1.

## Primitives

| Part | Choice |
| --- | --- |
| KEM | X-Wing, as in draft-connolly-cfrg-xwing-kem: ML-KEM-768 and X25519. The `x-wing` crate, checked against the draft's vectors in [`data/x-wing-test-vectors.json`](data/x-wing-test-vectors.json). Decapsulation rejects a non-contributory X25519 share. |
| Box | XSalsa20-Poly1305, as today's seals use. |
| Box key | BLAKE3 in key derivation mode. |
| Nonce | The first 24 bytes of BLAKE3 over the nonce material, as today: the stable JSON of `{ in: <CoValue ID>, tx: <transaction ID> }`. |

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

**To a group's suite key**, context `cojson 2026-12-05 hybrid seal to group box key`, with no sender, like today's `sealForGroup`:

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

The same for every numbered suite.

| Value | Form |
| --- | --- |
| A suite's public key | `suiteSealer_U` and its bytes in base64url. Suite 1's has 1216. |
| Its short ID, for record names | `suiteSealer_z` and the first 16 bytes of its BLAKE3 hash in base58 |
| Sealed to a member | `suiteSealed_U` and the sealed value in base64url |
| Sealed to a group | `suiteSealedForGroup_U` and the sealed value in base64url |

## Records

`<suite>` is the suite's number, so suite 1's are `sealer_1`, `groupSealer_1`, and so on.

| Record | Where | Value | Who may write it |
| --- | --- | --- | --- |
| `sealer_<suite>` | an account | the account's public key | the account |
| `groupSealer_<suite>` | a group | `<read key ID>@<public key>` for that read key | an admin or manager |
| `sealerFor_<suite>_<agent ID>` | a group | an invite agent's public key | an admin or manager |
| `<key ID>_sealedFor_<suite>_<account or agent ID>` | a group or account | the key, sealed to that member | whoever may reveal keys today |
| `<key ID>_sealedFor_<suite>_<short ID>` | a group | the key, sealed to a parent group's public key | whoever may reveal keys today |

The classic `<key ID>_sealedFor_<sealer ID>` has no number after `_sealedFor_`.

A build from before v2 has no rule for these names and drops them as invalid. It reads everything else as before. A build from v2 on keeps these rights for every suite number, the ones it doesn't know included.

## Rules

- **Every build reads every suite it knows.** It tries the newest suite's copy first, and the classic one last.
- **A suite it doesn't know** changes nothing: the build keeps the records, opens none of them, and reads the group from the copies it can open. One thing counts them: an admin changes the read key when a member left holding any suite's copy of it.
- **Every account publishes `sealer_<suite>`** for each numbered suite its build knows, when it is created, and the first time it loads without one.
- **The sealing suite** is a number on the crypto provider, `sealingSuite`: the suite it writes. `0`, the default, writes only classic seals, which every build opens. A numbered suite writes:
  - a copy sealed with it to each member that published a key for it, and a classic copy to one that hasn't;
  - no copy of a new read key to a member without a key for it, so a key change leaves the read key under no classic seal;
  - a key sealed to a parent group's `groupSealer_<suite>` when the writer doesn't hold the parent's current read key and that sealer is for that key. Without such a sealer, a writer who isn't a member of the parent seals to its classic sealer when extending it, and a key change leaves the parent without a copy, as in suite 0;
  - `groupSealer_<suite>` on a new group and on each key change.
- **An invite made in a numbered suite** publishes its agent's key as `sealerFor_<suite>_<agent ID>`, written with the invite. The agent counts as a member with a key for that suite, so a key change seals the new read key to it and the invite still works after one.
- **Any other agent**, other than an account's own, has no key for a numbered suite. That covers an invite made in suite 0 or by a build from before v2. In a numbered suite it gets no copy of a new read key, so after a key change the invite no longer joins.
- **A group moved to suite N** is one whose current read key has no classic copy and none of a suite below N, nothing sealed to a parent's classic sealer, a `groupSealer_<N>` for that key, and each parent moved to N and holding it under that parent's current key. A group everyone can read counts as moved, and an account needs no `groupSealer_<N>`. `RawGroup.isSealedTo(N)` checks this from record names. `RawGroup.ensureSealedTo(N)` moves a group when N is the sealing suite, for an admin or manager, once its parents have moved. It then gives the current key and the write-only keys to each parent without the current key and to members who published a key for N since.
- **An account in a numbered suite** changes its own read key once, when it loads with a classic copy, and seals the new key to its own key for that suite.

## Test vectors

`data/suite-1-seal-vectors.json` holds one seal of each kind for suite 1, made with fixed encapsulation randomness: recipient seed `07` × 32, sender X25519 secret `01` × 32, recipient X25519 secret `02` × 32, encapsulation randomness `2a` × 64. `suite_seal::tests::frozen_vectors` remakes and opens them, and the wasm and napi tests open them through each binding. The key derivation is frozen in `packages/cojson/src/tests/suiteSealing.test.ts`, on each backend. A new suite adds its own file and leaves this one as it is.

## Content encryption

A content cipher is a number that fixes how a read key encrypts content. The text's prefix says which. A prefix the build doesn't know fails to open.

| Cipher | Prefix | Meaning | This build |
| --- | --- | --- | --- |
| 0 | `encrypted_U` | XSalsa20 with no tag, as before v2 | reads and writes |
| 1 | `encrypted_1_U` | XChaCha20-Poly1305, as in draft-irtf-cfrg-xchacha-03 | reads |

After the prefix comes base64url with padding. In cipher 1 it holds the ciphertext, then its 16-byte tag. The key is the read key secret's 32 raw bytes.

### Cipher 1's nonce and additional data

The nonce is the first 24 bytes of BLAKE3 over the nonce input. All of these are UTF-8 strings, joined with nothing between them.

| Content | Nonce input | Additional data |
| --- | --- | --- |
| A transaction's changes | `<place>` | `<place><key ID>` |
| A transaction's meta | `<place>/meta` | `<place><key ID>/meta` |
| A key encrypted with another key, `<key ID>_for_<key ID>` | `<keys>` | `<keys>` |

- `<place>` is the stable JSON of `{ in: <CoValue ID>, tx: { sessionID, txIndex } }`, as in cipher 0.
- `<keys>` is the stable JSON of `{ encryptedID, encryptingID }`, as in cipher 0.
- `<key ID>` is the transaction's `keyUsed`.

Cipher 0 encrypts a transaction's changes and meta with one nonce. Cipher 1 can't: two messages under one nonce give away both, and let anyone who sees them forge more. So meta has its own.

The additional data ties content to its place and its key. Moved to another CoValue, session, index, or key ID, or swapped between changes and meta, it fails to open.

### Rules

- **Every build from here on reads both ciphers**, side by side in one CoValue. Nothing is encrypted again.
- **No build writes cipher 1 yet.** A build from before it can't load a CoValue that holds a transaction in it, so a writer waits until those builds are gone.

### Test vectors

`data/content-cipher-1-vectors.json` holds one of each kind, made with `@noble/ciphers` and `@noble/hashes`. `tests/content_cipher_1.rs` opens them through a session log. `packages/cojson/src/tests/contentCipher1.test.ts` makes them again with that other implementation, and opens them on each backend.
