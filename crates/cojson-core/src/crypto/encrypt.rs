use crate::crypto::error::CryptoError;
use crate::hash::blake3::generate_nonce;
use bs58;

/// Decodes a "keySecret_z"-prefixed base58 key secret.
fn decode_key_secret(key_secret: &str) -> Result<Vec<u8>, CryptoError> {
    let encoded = key_secret
        .strip_prefix("keySecret_z")
        .ok_or(CryptoError::InvalidPrefix("key secret", "keySecret_z"))?;
    bs58::decode(encoded)
        .into_vec()
        .map_err(|e| CryptoError::Base58Error(e.to_string()))
}

/// Internal function to encrypt bytes with a key secret and nonce material.
/// Takes a base58-encoded key secret with "keySecret_z" prefix and raw nonce material.
/// Returns the encrypted bytes or a CryptoError if the key format is invalid.
pub fn encrypt(
    plaintext: &[u8],
    key_secret: &str,
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    let key = decode_key_secret(key_secret)?;

    // Generate nonce from nonce material
    let nonce = generate_nonce(nonce_material);

    // Encrypt using XSalsa20
    super::xsalsa20::encrypt_xsalsa20_raw(&key, &nonce, plaintext)
}

/// Internal function to decrypt bytes with a key secret and nonce material.
/// Takes a base58-encoded key secret with "keySecret_z" prefix and raw nonce material.
/// Returns the decrypted bytes or a CryptoError if the key format is invalid.
pub fn decrypt(
    ciphertext: &[u8],
    key_secret: &str,
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    let key = decode_key_secret(key_secret)?;

    // Generate nonce from nonce material
    let nonce = generate_nonce(nonce_material);

    // Decrypt using XSalsa20
    super::xsalsa20::decrypt_xsalsa20_raw(&key, &nonce, ciphertext)
}

/// Opens content cipher 1 outside a transaction, as for a key encrypted with
/// another key. The nonce material is also the additional data, so the bytes
/// open only where they were made. See FORMAT-V2.md, Content encryption.
pub fn decrypt_cipher_1(
    ciphertext: &[u8],
    key_secret: &str,
    nonce_material: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    super::xchacha20poly1305::decrypt_xchacha20_poly1305(
        &decode_key_secret(key_secret)?,
        &generate_nonce(nonce_material),
        nonce_material,
        ciphertext,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE, Engine as _};

    #[test]
    fn test_encrypt_decrypt() {
        // Test data
        let plaintext = b"Hello, World!";
        let key_secret = "keySecret_z11111111111111111111111111111111"; // Example base58 encoded key
        let nonce_material = b"test_nonce_material";

        // Test encryption
        let ciphertext = encrypt(plaintext, key_secret, nonce_material).unwrap();
        assert!(!ciphertext.is_empty());

        // Test decryption
        let decrypted = decrypt(&ciphertext, key_secret, nonce_material).unwrap();
        assert_eq!(&*decrypted, plaintext);
    }

    #[test]
    fn test_invalid_key_secret() {
        let plaintext = b"test";
        let nonce_material = b"nonce";

        // Test with invalid key secret format
        let result = encrypt(plaintext, "invalid_key", nonce_material);
        assert!(result.is_err());

        // Test with invalid base58 encoding
        let result = encrypt(plaintext, "keySecret_z!!!!", nonce_material);
        assert!(result.is_err());
    }

    #[derive(serde::Deserialize)]
    struct Vectors {
        key: Key,
        #[serde(rename = "keySecret")]
        key_secret: EncryptedKeySecret,
    }

    #[derive(serde::Deserialize)]
    struct Key {
        secret: String,
    }

    #[derive(serde::Deserialize)]
    struct EncryptedKeySecret {
        plaintext: String,
        #[serde(rename = "nonceInput")]
        nonce_material: String,
        encrypted: String,
    }

    #[test]
    fn cipher_1_opens_the_frozen_key_secret_and_nothing_else() {
        let vectors: Vectors =
            serde_json::from_str(include_str!("../../data/content-cipher-1-vectors.json")).unwrap();
        let frozen = &vectors.key_secret;
        let ciphertext = URL_SAFE
            .decode(frozen.encrypted.strip_prefix("encrypted_1_U").unwrap())
            .unwrap();
        let material = frozen.nonce_material.as_bytes();

        let opened = decrypt_cipher_1(&ciphertext, &vectors.key.secret, material).unwrap();
        assert_eq!(&*opened, frozen.plaintext.as_bytes());

        let mut changed = ciphertext.clone();
        changed[0] ^= 1;
        let other_key = "keySecret_z11111111111111111111111111111111";
        for refused in [
            decrypt_cipher_1(&changed, &vectors.key.secret, material),
            decrypt_cipher_1(&ciphertext, other_key, material),
            decrypt_cipher_1(&ciphertext, &vectors.key.secret, b"elsewhere"),
        ] {
            assert!(matches!(refused, Err(CryptoError::WrongTag)));
        }
    }
}
