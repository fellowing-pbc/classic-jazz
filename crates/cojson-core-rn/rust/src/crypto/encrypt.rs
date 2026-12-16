use super::ed25519::CryptoErrorUniffi;
use cojson_core::crypto::encrypt as encrypt_crypto;

/// Uniffi-exposed function to encrypt bytes with a key secret and nonce material.
/// - `value`: The raw bytes to encrypt
/// - `key_secret`: A base58-encoded key secret with "keySecret_z" prefix
/// - `nonce_material`: Raw bytes used to generate the nonce
/// Returns the encrypted bytes or throws an error if encryption fails.
#[uniffi::export]
pub fn encrypt(
    value: &[u8],
    key_secret: String,
    nonce_material: &[u8],
) -> Result<Vec<u8>, CryptoErrorUniffi> {
    encrypt_crypto::encrypt(value, &key_secret, nonce_material)
        .map(|encrypted| encrypted.into())
        .map_err(Into::into)
}

/// Uniffi-exposed function to decrypt bytes with a key secret and nonce material.
/// - `ciphertext`: The encrypted bytes to decrypt
/// - `key_secret`: A base58-encoded key secret with "keySecret_z" prefix
/// - `nonce_material`: Raw bytes used to generate the nonce (must match encryption)
/// Returns the decrypted bytes or throws an error if decryption fails.
#[uniffi::export]
pub fn decrypt(
    ciphertext: &[u8],
    key_secret: String,
    nonce_material: &[u8],
) -> Result<Vec<u8>, CryptoErrorUniffi> {
    encrypt_crypto::decrypt(ciphertext, &key_secret, nonce_material)
        .map(|decrypted| decrypted.into())
        .map_err(Into::into)
}

/// Uniffi-exposed function for opening content cipher 1, XChaCha20-Poly1305.
/// Takes the same arguments as `decrypt`, and fails when the ciphertext was changed or
/// comes from somewhere else. See cojson-core/FORMAT-V2.md, Content encryption.
#[uniffi::export]
pub fn decrypt_cipher_1(
    ciphertext: &[u8],
    key_secret: String,
    nonce_material: &[u8],
) -> Result<Vec<u8>, CryptoErrorUniffi> {
    encrypt_crypto::decrypt_cipher_1(ciphertext, &key_secret, nonce_material)
        .map(|decrypted| decrypted.into())
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE, Engine as _};
    use serde_json::Value;

    #[test]
    fn opens_the_frozen_cipher_1_vector() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../cojson-core/data/content-cipher-1-vectors.json"
        ))
        .unwrap();
        let text = |value: &Value| value.as_str().unwrap().to_string();
        let frozen = &vectors["keySecret"];
        let encrypted = text(&frozen["encrypted"]);
        let ciphertext = URL_SAFE
            .decode(encrypted.strip_prefix("encrypted_1_U").unwrap())
            .unwrap();
        let key_secret = text(&vectors["key"]["secret"]);

        let opened = decrypt_cipher_1(
            &ciphertext,
            key_secret.clone(),
            text(&frozen["nonceInput"]).as_bytes(),
        )
        .unwrap();
        assert_eq!(opened, text(&frozen["plaintext"]).into_bytes());
        assert!(matches!(
            decrypt_cipher_1(&ciphertext, key_secret, b"elsewhere"),
            Err(CryptoErrorUniffi::WrongTag)
        ));
    }
}
