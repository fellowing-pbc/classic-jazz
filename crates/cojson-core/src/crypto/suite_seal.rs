//! Sealing by suite. A suite is a number that fixes the key exchange and the box.
//! Suite 1, the only one, is X-Wing (X25519 + ML-KEM-768) around an
//! XSalsa20-Poly1305 box. The byte format is frozen in `FORMAT-V2.md`.
//!
//! A seal to a member also mixes in the X25519 secret shared by the sender's and
//! the recipient's sealer keys, so it still proves its sender the way `seal` does.
//! A seal to a group's suite key is anonymous, like `seal_for_group`.

use crate::crypto::error::CryptoError;
use crate::crypto::x25519::{x25519_diffie_hellman, x25519_public_key};
use crate::crypto::xsalsa20::{decrypt_xsalsa20_poly1305, encrypt_xsalsa20_poly1305};
use crate::hash::blake3::generate_nonce;
use rand::RngCore;
use rand_core_0_10::{TryCryptoRng, TryRng};
use std::convert::Infallible;
use x_wing::{
    kem::{Decapsulator, Encapsulate, KeyExport, TryDecapsulate},
    Ciphertext, CryptoRng, DecapsulationKeyRejectNonContrib, EncapsulationKey, CIPHERTEXT_SIZE,
    DECAPSULATION_KEY_SIZE, ENCAPSULATION_KEY_SIZE,
};
use zeroize::Zeroizing;

pub const SUITE_XWING_XSALSA20_POLY1305: u8 = 0x01;
pub const X_WING_PUBLIC_KEY_SIZE: usize = ENCAPSULATION_KEY_SIZE;
pub const X_WING_SECRET_SEED_SIZE: usize = DECAPSULATION_KEY_SIZE;
const HEADER_SIZE: usize = 1 + CIPHERTEXT_SIZE;

const MEMBER_BOX_KEY_CONTEXT: &str = "cojson 2026-12-05 hybrid seal to member box key";
const GROUP_BOX_KEY_CONTEXT: &str = "cojson 2026-12-05 hybrid seal to group box key";

/// The operating system's randomness, through the RNG traits X-Wing takes.
struct OsRng;

impl TryRng for OsRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(rand::rngs::OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(rand::rngs::OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        rand::rngs::OsRng.fill_bytes(dst);
        Ok(())
    }
}

impl TryCryptoRng for OsRng {}

/// Every call goes through here, so a suite this build lacks is named in the error.
fn require_known_suite(suite: u8) -> Result<(), CryptoError> {
    match suite {
        SUITE_XWING_XSALSA20_POLY1305 => Ok(()),
        unknown => Err(CryptoError::UnknownSuite(unknown)),
    }
}

fn decapsulation_key(seed: &[u8]) -> Result<DecapsulationKeyRejectNonContrib, CryptoError> {
    let seed: Zeroizing<[u8; X_WING_SECRET_SEED_SIZE]> = Zeroizing::new(
        seed.try_into()
            .map_err(|_| CryptoError::InvalidKeyLength(X_WING_SECRET_SEED_SIZE, seed.len()))?,
    );
    Ok(DecapsulationKeyRejectNonContrib::from(*seed))
}

fn encapsulation_key(public_key: &[u8]) -> Result<EncapsulationKey, CryptoError> {
    if public_key.len() != X_WING_PUBLIC_KEY_SIZE {
        return Err(CryptoError::InvalidKeyLength(
            X_WING_PUBLIC_KEY_SIZE,
            public_key.len(),
        ));
    }
    EncapsulationKey::try_from(public_key)
        .map_err(|_| CryptoError::InvalidPublicKey("not an X-Wing public key".into()))
}

fn decode_prefixed(
    value: &str,
    prefix: &'static str,
    what: &'static str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let encoded = value
        .strip_prefix(prefix)
        .ok_or(CryptoError::InvalidPrefix(what, prefix))?;
    bs58::decode(encoded)
        .into_vec()
        .map(Zeroizing::new)
        .map_err(|e| CryptoError::Base58Error(e.to_string()))
}

/// A suite's public key for a secret seed. In suite 1, the 1216-byte X-Wing
/// public key for a 32-byte seed.
pub fn suite_sealer_public_key(suite: u8, seed: &[u8]) -> Result<Box<[u8]>, CryptoError> {
    require_known_suite(suite)?;
    Ok(decapsulation_key(seed)?
        .encapsulation_key()
        .to_bytes()
        .to_vec()
        .into_boxed_slice())
}

struct MemberBinding<'a> {
    x25519_shared_secret: &'a [u8; 32],
    sender_public_key: &'a [u8; 32],
    recipient_public_key: &'a [u8; 32],
}

fn box_key(
    member: Option<&MemberBinding>,
    xwing_shared_key: &[u8],
    xwing_ciphertext: &[u8],
    recipient_suite_public_key: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(match member {
        Some(_) => MEMBER_BOX_KEY_CONTEXT,
        None => GROUP_BOX_KEY_CONTEXT,
    });
    hasher.update(&[SUITE_XWING_XSALSA20_POLY1305]);
    hasher.update(xwing_shared_key);
    if let Some(member) = member {
        hasher.update(member.x25519_shared_secret);
    }
    hasher.update(xwing_ciphertext);
    if let Some(member) = member {
        hasher.update(member.sender_public_key);
        hasher.update(member.recipient_public_key);
    }
    hasher.update(recipient_suite_public_key);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn seal_with_rng<R: CryptoRng + ?Sized>(
    rng: &mut R,
    message: &[u8],
    member: Option<&MemberBinding>,
    recipient_suite_public_key: &[u8],
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    let (xwing_ciphertext, xwing_shared_key) =
        encapsulation_key(recipient_suite_public_key)?.encapsulate_with_rng(rng);
    let xwing_shared_key = Zeroizing::new(xwing_shared_key);

    let key = box_key(
        member,
        xwing_shared_key.as_slice(),
        xwing_ciphertext.as_slice(),
        recipient_suite_public_key,
    );
    let boxed = encrypt_xsalsa20_poly1305(&*key, &generate_nonce(nonce_material), message)?;

    let mut sealed = Vec::with_capacity(HEADER_SIZE + boxed.len());
    sealed.push(SUITE_XWING_XSALSA20_POLY1305);
    sealed.extend_from_slice(xwing_ciphertext.as_slice());
    sealed.extend_from_slice(&boxed);
    Ok(sealed.into_boxed_slice())
}

fn unseal_inner(
    sealed: &[u8],
    member: Option<&MemberBinding>,
    recipient_suite_seed: &[u8],
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    if let Some(&suite) = sealed.first() {
        require_known_suite(suite)?;
    }
    if sealed.len() < HEADER_SIZE {
        return Err(CryptoError::InvalidKeyLength(HEADER_SIZE, sealed.len()));
    }
    let xwing_ciphertext_bytes = &sealed[1..HEADER_SIZE];
    let xwing_ciphertext =
        Ciphertext::try_from(xwing_ciphertext_bytes).map_err(|_| CryptoError::CipherError)?;

    let recipient = decapsulation_key(recipient_suite_seed)?;
    let xwing_shared_key = Zeroizing::new(
        recipient
            .try_decapsulate(&xwing_ciphertext)
            .map_err(|_| CryptoError::WrongTag)?,
    );

    let key = box_key(
        member,
        xwing_shared_key.as_slice(),
        xwing_ciphertext_bytes,
        &recipient.encapsulation_key().to_bytes(),
    );
    decrypt_xsalsa20_poly1305(
        &*key,
        &generate_nonce(nonce_material),
        &sealed[HEADER_SIZE..],
    )
}

fn x25519_public_key_of(secret: &[u8]) -> Result<[u8; 32], CryptoError> {
    x25519_public_key(secret)
}

/// Seal `message` to a member with a suite, from the sender's sealer key.
/// - `sender_secret`: `sealerSecret_z…`, the sender's X25519 secret
/// - `recipient_id`: `sealer_z…`, the recipient's X25519 public key
/// - `recipient_suite_public_key`: the recipient's public key for that suite
pub fn suite_seal(
    suite: u8,
    message: &[u8],
    sender_secret: &str,
    recipient_id: &str,
    recipient_suite_public_key: &[u8],
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    require_known_suite(suite)?;
    let sender_secret = decode_prefixed(sender_secret, "sealerSecret_z", "sealer secret")?;
    let recipient_public_key = decode_prefixed(recipient_id, "sealer_z", "sealer ID")?;
    let sender_public_key = x25519_public_key_of(&sender_secret)?;
    let recipient_public_key: [u8; 32] = recipient_public_key
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength(32, recipient_public_key.len()))?;
    let x25519_shared_secret = Zeroizing::new(x25519_diffie_hellman(
        &sender_secret,
        &recipient_public_key,
    )?);

    seal_with_rng(
        &mut OsRng,
        message,
        Some(&MemberBinding {
            x25519_shared_secret: &x25519_shared_secret,
            sender_public_key: &sender_public_key,
            recipient_public_key: &recipient_public_key,
        }),
        recipient_suite_public_key,
        nonce_material,
    )
}

/// Open a seal made by `suite_seal`.
/// - `recipient_secret`: `sealerSecret_z…`, the recipient's X25519 secret
/// - `recipient_suite_seed`: the recipient's secret seed for the seal's suite
/// - `sender_id`: `sealer_z…`, the X25519 public key of the claimed sender
pub fn suite_unseal(
    sealed: &[u8],
    recipient_secret: &str,
    recipient_suite_seed: &[u8],
    sender_id: &str,
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    let recipient_secret = decode_prefixed(recipient_secret, "sealerSecret_z", "sealer secret")?;
    let sender_public_key = decode_prefixed(sender_id, "sealer_z", "sealer ID")?;
    let recipient_public_key = x25519_public_key_of(&recipient_secret)?;
    let sender_public_key: [u8; 32] = sender_public_key
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength(32, sender_public_key.len()))?;
    let x25519_shared_secret = Zeroizing::new(x25519_diffie_hellman(
        &recipient_secret,
        &sender_public_key,
    )?);

    unseal_inner(
        sealed,
        Some(&MemberBinding {
            x25519_shared_secret: &x25519_shared_secret,
            sender_public_key: &sender_public_key,
            recipient_public_key: &recipient_public_key,
        }),
        recipient_suite_seed,
        nonce_material,
    )
}

/// Seal `message` to a group's suite key, with no sender.
pub fn suite_seal_for_group(
    suite: u8,
    message: &[u8],
    recipient_suite_public_key: &[u8],
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    require_known_suite(suite)?;
    seal_with_rng(
        &mut OsRng,
        message,
        None,
        recipient_suite_public_key,
        nonce_material,
    )
}

/// Open a seal made by `suite_seal_for_group`.
pub fn suite_unseal_for_group(
    sealed: &[u8],
    recipient_suite_seed: &[u8],
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    unseal_inner(sealed, None, recipient_suite_seed, nonce_material)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::seal::{seal, unseal};
    use serde::Deserialize;
    use x_wing::{kem::Decapsulate, Kem, XWingKem};

    /// Hands out fixed bytes, so a seal comes out the same every time.
    struct FixedRng(Vec<u8>);

    impl TryRng for FixedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            rand_core_0_10::utils::next_word_via_fill(self)
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            rand_core_0_10::utils::next_word_via_fill(self)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            dst.copy_from_slice(&self.0[..dst.len()]);
            self.0.drain(..dst.len());
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRng {}

    fn sealer_secret(byte: u8) -> String {
        format!("sealerSecret_z{}", bs58::encode([byte; 32]).into_string())
    }

    fn sealer_id(byte: u8) -> String {
        crate::crypto::x25519::get_sealer_id(&sealer_secret(byte)).unwrap()
    }

    fn member_binding_parts(sender: u8, recipient: u8) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let shared =
            x25519_diffie_hellman(&[sender; 32], &x25519_public_key(&[recipient; 32]).unwrap())
                .unwrap();
        (
            shared,
            x25519_public_key(&[sender; 32]).unwrap(),
            x25519_public_key(&[recipient; 32]).unwrap(),
        )
    }

    const X_WING: u8 = SUITE_XWING_XSALSA20_POLY1305;
    const SEED: [u8; 32] = [7u8; 32];

    #[derive(Deserialize)]
    struct XWingVector {
        seed: String,
        eseed: String,
        ss: String,
        sk: String,
        pk: String,
        ct: String,
    }

    #[test]
    fn x_wing_matches_its_published_vectors() {
        let vectors: Vec<XWingVector> = serde_json::from_str(
            &std::fs::read_to_string("data/x-wing-test-vectors.json").unwrap(),
        )
        .unwrap();
        assert_eq!(vectors.len(), 3);

        for vector in vectors {
            let seed = hex::decode(&vector.seed).unwrap();
            let (sk, pk) = XWingKem::generate_keypair_from_rng(&mut FixedRng(seed.clone()));
            assert_eq!(hex::encode(sk.as_bytes()), vector.sk);
            assert_eq!(hex::encode(pk.to_bytes()), vector.pk);
            assert_eq!(
                hex::encode(suite_sealer_public_key(X_WING, &seed).unwrap()),
                vector.pk
            );

            let (ct, ss) =
                pk.encapsulate_with_rng(&mut FixedRng(hex::decode(&vector.eseed).unwrap()));
            assert_eq!(hex::encode(ct.as_slice()), vector.ct);
            assert_eq!(hex::encode(ss.as_slice()), vector.ss);
            assert_eq!(hex::encode(sk.decapsulate(&ct).as_slice()), vector.ss);
        }
    }

    #[test]
    fn seals_to_a_member_and_back() {
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        assert_eq!(pk.len(), X_WING_PUBLIC_KEY_SIZE);

        let sealed = suite_seal(
            X_WING,
            b"group key",
            &sealer_secret(1),
            &sealer_id(2),
            &pk,
            b"nonce",
        )
        .unwrap();
        assert_eq!(sealed.len(), 1 + 1120 + b"group key".len() + 16);
        assert_eq!(sealed[0], SUITE_XWING_XSALSA20_POLY1305);
        assert_eq!(
            &*suite_unseal(&sealed, &sealer_secret(2), &SEED, &sealer_id(1), b"nonce").unwrap(),
            b"group key"
        );
    }

    #[test]
    fn seals_to_a_group_and_back() {
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        let sealed = suite_seal_for_group(X_WING, b"group key", &pk, b"nonce").unwrap();
        assert_eq!(sealed.len(), 1 + 1120 + b"group key".len() + 16);
        assert_eq!(
            &*suite_unseal_for_group(&sealed, &SEED, b"nonce").unwrap(),
            b"group key"
        );
    }

    #[test]
    fn every_seal_is_different() {
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        let first = suite_seal(
            X_WING,
            b"group key",
            &sealer_secret(1),
            &sealer_id(2),
            &pk,
            b"nonce",
        )
        .unwrap();
        let second = suite_seal(
            X_WING,
            b"group key",
            &sealer_secret(1),
            &sealer_id(2),
            &pk,
            b"nonce",
        )
        .unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn a_wrong_ml_kem_part_does_not_open() {
        // Same X25519 secrets, but the ML-KEM half of the recipient's key belongs to someone else.
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        let other_pk = suite_sealer_public_key(X_WING, &[8u8; 32]).unwrap();
        let mut mixed_pk = other_pk.to_vec();
        mixed_pk[1184..].copy_from_slice(&pk[1184..]);

        let sealed = suite_seal(
            X_WING,
            b"group key",
            &sealer_secret(1),
            &sealer_id(2),
            &mixed_pk,
            b"nonce",
        )
        .unwrap();
        assert!(suite_unseal(&sealed, &sealer_secret(2), &SEED, &sealer_id(1), b"nonce").is_err());

        let sealed = suite_seal_for_group(X_WING, b"group key", &mixed_pk, b"nonce").unwrap();
        assert!(suite_unseal_for_group(&sealed, &SEED, b"nonce").is_err());
    }

    #[test]
    fn a_seal_made_without_the_senders_x25519_secret_does_not_open() {
        // A forger knows every public key, and can sign, but holds only their own X25519 secret.
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        let (forged_shared, _, recipient_public_key) = member_binding_parts(9, 2);
        let (_, real_sender_public_key, _) = member_binding_parts(1, 2);

        let forged = seal_with_rng(
            &mut OsRng,
            b"planted key",
            Some(&MemberBinding {
                x25519_shared_secret: &forged_shared,
                sender_public_key: &real_sender_public_key,
                recipient_public_key: &recipient_public_key,
            }),
            &pk,
            b"nonce",
        )
        .unwrap();
        assert!(suite_unseal(&forged, &sealer_secret(2), &SEED, &sealer_id(1), b"nonce").is_err());

        let anonymous = suite_seal_for_group(X_WING, b"planted key", &pk, b"nonce").unwrap();
        assert!(suite_unseal(
            &anonymous,
            &sealer_secret(2),
            &SEED,
            &sealer_id(1),
            b"nonce"
        )
        .is_err());
    }

    #[test]
    fn rejects_a_wrong_key_nonce_sender_or_suite() {
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        let mut sealed = suite_seal(
            X_WING,
            b"group key",
            &sealer_secret(1),
            &sealer_id(2),
            &pk,
            b"nonce",
        )
        .unwrap();

        assert!(suite_unseal(
            &sealed,
            &sealer_secret(2),
            &[8u8; 32],
            &sealer_id(1),
            b"nonce"
        )
        .is_err());
        assert!(suite_unseal(&sealed, &sealer_secret(3), &SEED, &sealer_id(1), b"nonce").is_err());
        assert!(suite_unseal(&sealed, &sealer_secret(2), &SEED, &sealer_id(3), b"nonce").is_err());
        assert!(suite_unseal(&sealed, &sealer_secret(2), &SEED, &sealer_id(1), b"other").is_err());
        assert!(suite_unseal_for_group(&sealed, &SEED, b"nonce").is_err());

        sealed[0] = 0x02;
        assert!(matches!(
            suite_unseal(&sealed, &sealer_secret(2), &SEED, &sealer_id(1), b"nonce"),
            Err(CryptoError::UnknownSuite(0x02))
        ));
        assert!(suite_unseal(
            &sealed[..100],
            &sealer_secret(2),
            &SEED,
            &sealer_id(1),
            b"nonce"
        )
        .is_err());
    }

    #[test]
    fn refuses_a_suite_it_does_not_know() {
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        for suite in [0x00, 0x02, 0xff] {
            assert!(matches!(
                suite_sealer_public_key(suite, &SEED),
                Err(CryptoError::UnknownSuite(s)) if s == suite
            ));
            assert!(matches!(
                suite_seal(suite, b"group key", &sealer_secret(1), &sealer_id(2), &pk, b"nonce"),
                Err(CryptoError::UnknownSuite(s)) if s == suite
            ));
            assert!(matches!(
                suite_seal_for_group(suite, b"group key", &pk, b"nonce"),
                Err(CryptoError::UnknownSuite(s)) if s == suite
            ));
            // A later suite's seal may be shorter than suite 1's header.
            assert!(matches!(
                suite_unseal_for_group(&[suite, 1, 2, 3], &SEED, b"nonce"),
                Err(CryptoError::UnknownSuite(s)) if s == suite
            ));
        }
        assert!(suite_unseal_for_group(&[], &SEED, b"nonce").is_err());
    }

    #[test]
    fn a_suite_seal_does_not_open_as_a_classic_one() {
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        let sealed = suite_seal(
            X_WING,
            b"group key",
            &sealer_secret(1),
            &sealer_id(2),
            &pk,
            b"nonce",
        )
        .unwrap();
        assert!(unseal(&sealed, &sealer_secret(2), &sealer_id(1), b"nonce").is_err());

        let classic = seal(b"group key", &sealer_secret(1), &sealer_id(2), b"nonce").unwrap();
        assert!(suite_unseal(&classic, &sealer_secret(2), &SEED, &sealer_id(1), b"nonce").is_err());
    }

    // Frozen: these bytes must never change. See FORMAT-V2.md, Test vectors.
    const FROZEN_ENCAPSULATION_RANDOMNESS: [u8; 64] = [0x2a; 64];

    fn frozen_member_seal() -> Box<[u8]> {
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        let (shared, sender_public_key, recipient_public_key) = member_binding_parts(1, 2);
        seal_with_rng(
            &mut FixedRng(FROZEN_ENCAPSULATION_RANDOMNESS.to_vec()),
            br#""keySecret_zFrozen""#,
            Some(&MemberBinding {
                x25519_shared_secret: &shared,
                sender_public_key: &sender_public_key,
                recipient_public_key: &recipient_public_key,
            }),
            &pk,
            br#"{"in":"co_zFrozen","tx":{"sessionID":"co_zFrozen_session_zFrozen","txIndex":0}}"#,
        )
        .unwrap()
    }

    fn frozen_group_seal() -> Box<[u8]> {
        let pk = suite_sealer_public_key(X_WING, &SEED).unwrap();
        seal_with_rng(
            &mut FixedRng(FROZEN_ENCAPSULATION_RANDOMNESS.to_vec()),
            br#""keySecret_zFrozen""#,
            None,
            &pk,
            br#"{"in":"co_zFrozen","tx":{"sessionID":"co_zFrozen_session_zFrozen","txIndex":0}}"#,
        )
        .unwrap()
    }

    #[test]
    fn frozen_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string("data/suite-1-seal-vectors.json").unwrap(),
        )
        .unwrap();

        let member = frozen_member_seal();
        let group = frozen_group_seal();
        assert_eq!(
            hex::encode(&member),
            vectors["member"]["sealed"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(&group),
            vectors["group"]["sealed"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(suite_sealer_public_key(X_WING, &SEED).unwrap()),
            vectors["recipientSuitePublicKey"].as_str().unwrap()
        );

        assert_eq!(vectors["suite"].as_u64().unwrap(), u64::from(X_WING));

        let nonce = vectors["nonceMaterial"].as_str().unwrap().as_bytes();
        assert_eq!(
            &*suite_unseal(&member, &sealer_secret(2), &SEED, &sealer_id(1), nonce).unwrap(),
            vectors["message"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            &*suite_unseal_for_group(&group, &SEED, nonce).unwrap(),
            vectors["message"].as_str().unwrap().as_bytes()
        );
    }
}
