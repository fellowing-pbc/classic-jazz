//! Reading content cipher 1 through a session log, against the frozen vectors.
//! See FORMAT-V2.md, Content encryption.

use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use cojson_core::core::{
    CoID, CoJsonCoreError, KeyID, KeySecret, SessionID, SessionLogInternal, Signature,
    SignerSecret, Transaction, TransactionMode,
};
use serde::Deserialize;

const PREFIX: &str = "encrypted_1_U";

#[derive(Deserialize)]
struct Vectors {
    key: Key,
    transaction: TransactionVector,
}

#[derive(Deserialize)]
struct Key {
    id: String,
    secret: String,
}

#[derive(Deserialize)]
struct TransactionVector {
    #[serde(rename = "coID")]
    co_id: String,
    #[serde(rename = "sessionID")]
    session_id: String,
    changes: Encrypted,
    meta: Encrypted,
}

#[derive(Deserialize)]
struct Encrypted {
    plaintext: String,
    encrypted: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("../data/content-cipher-1-vectors.json")).unwrap()
}

/// A log that holds the given transaction last, after `index` others.
struct Log<'a> {
    co_id: &'a str,
    session_id: &'a str,
    index: u32,
    key_used: &'a str,
    changes: &'a str,
    meta: Option<&'a str>,
}

impl<'a> Log<'a> {
    fn frozen(vectors: &'a Vectors) -> Self {
        Self {
            co_id: &vectors.transaction.co_id,
            session_id: &vectors.transaction.session_id,
            index: 0,
            key_used: &vectors.key.id,
            changes: &vectors.transaction.changes.encrypted,
            meta: Some(&vectors.transaction.meta.encrypted),
        }
    }

    fn build(&self) -> SessionLogInternal {
        let mut log = SessionLogInternal::new(
            CoID(self.co_id.to_string()),
            SessionID(self.session_id.to_string()),
            None,
        );
        for _ in 0..self.index {
            log.add_existing_trusting_transaction("[]".to_string(), 0, None)
                .unwrap();
        }
        log.add_existing_private_transaction(
            self.changes.to_string(),
            self.key_used.to_string(),
            0,
            self.meta.map(str::to_string),
        )
        .unwrap();
        log.commit_transactions(&Signature("signature_zUnchecked".to_string()), true)
            .unwrap();
        log
    }

    fn changes(&self, key_secret: &str) -> Result<String, CoJsonCoreError> {
        self.build()
            .decrypt_next_transaction_changes_json(self.index, KeySecret(key_secret.to_string()))
    }

    fn meta(&self, key_secret: &str) -> Result<Option<String>, CoJsonCoreError> {
        self.build()
            .decrypt_next_transaction_meta_json(self.index, KeySecret(key_secret.to_string()))
    }
}

#[test]
fn reads_the_frozen_changes_and_meta() {
    let vectors = vectors();
    let log = Log::frozen(&vectors);
    assert_eq!(
        log.changes(&vectors.key.secret).unwrap(),
        vectors.transaction.changes.plaintext
    );
    assert_eq!(
        log.meta(&vectors.key.secret).unwrap(),
        Some(vectors.transaction.meta.plaintext.clone())
    );
}

#[test]
fn refuses_changed_content() {
    let vectors = vectors();
    let encrypted = &vectors.transaction.changes.encrypted;
    let ciphertext = URL_SAFE.decode(&encrypted[PREFIX.len()..]).unwrap();

    for index in 0..ciphertext.len() {
        let mut changed = ciphertext.clone();
        changed[index] ^= 1;
        let changed = format!("{PREFIX}{}", URL_SAFE.encode(&changed));
        let log = Log {
            changes: &changed,
            ..Log::frozen(&vectors)
        };
        assert!(matches!(
            log.changes(&vectors.key.secret),
            Err(CoJsonCoreError::ContentAuthentication)
        ));
    }

    let cut = format!("{PREFIX}{}", URL_SAFE.encode(&ciphertext[..15]));
    for short in [cut.as_str(), PREFIX] {
        let log = Log {
            changes: short,
            ..Log::frozen(&vectors)
        };
        assert!(log.changes(&vectors.key.secret).is_err());
    }
}

#[test]
fn refuses_content_moved_to_another_place_or_key() {
    let vectors = vectors();
    let frozen = || Log::frozen(&vectors);
    let moved = [
        Log {
            co_id: "co_zOther",
            ..frozen()
        },
        Log {
            session_id: "co_zFrozen_session_zOther",
            ..frozen()
        },
        Log {
            index: 1,
            ..frozen()
        },
        Log {
            key_used: "key_zOther",
            ..frozen()
        },
        Log {
            changes: &vectors.transaction.meta.encrypted,
            meta: Some(&vectors.transaction.changes.encrypted),
            ..frozen()
        },
    ];
    for log in moved {
        assert!(matches!(
            log.changes(&vectors.key.secret),
            Err(CoJsonCoreError::ContentAuthentication)
        ));
        assert!(matches!(
            log.meta(&vectors.key.secret),
            Err(CoJsonCoreError::ContentAuthentication)
        ));
    }
}

#[test]
fn refuses_a_cipher_it_does_not_know() {
    let vectors = vectors();
    let unknown = vectors
        .transaction
        .changes
        .encrypted
        .replace(PREFIX, "encrypted_2_U");
    let log = Log {
        changes: &unknown,
        meta: Some(&unknown),
        ..Log::frozen(&vectors)
    };
    assert!(matches!(
        log.changes(&vectors.key.secret),
        Err(CoJsonCoreError::InvalidEncryptedPrefix)
    ));
    assert!(matches!(
        log.meta(&vectors.key.secret),
        Err(CoJsonCoreError::InvalidEncryptedPrefix)
    ));
}

#[test]
fn still_writes_cipher_0() {
    let vectors = vectors();
    let mut log = SessionLogInternal::new(
        CoID(vectors.transaction.co_id),
        SessionID(vectors.transaction.session_id),
        None,
    );
    let signer_secret = SignerSecret(format!(
        "signerSecret_z{}",
        bs58::encode([1; 32]).into_string()
    ));
    let (_, transaction) = log
        .add_new_transaction(
            "[]",
            TransactionMode::Private {
                key_id: KeyID(vectors.key.id),
                key_secret: KeySecret(vectors.key.secret),
            },
            &signer_secret,
            0,
            Some("{}".to_string()),
        )
        .unwrap();
    let Transaction::Private(transaction) = transaction else {
        panic!("expected a private transaction");
    };
    assert!(transaction
        .encrypted_changes
        .value
        .starts_with("encrypted_U"));
    assert!(transaction.meta.unwrap().value.starts_with("encrypted_U"));
}
