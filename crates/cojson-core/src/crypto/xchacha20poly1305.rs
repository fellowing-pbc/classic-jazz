//! XChaCha20-Poly1305, the box of content cipher 1. The format is frozen in
//! `FORMAT-V2.md`, Content encryption. This build reads it and never writes it,
//! so there is no encrypt.

use crate::crypto::error::CryptoError;
use crate::crypto::xsalsa20::cast_key_and_nonce;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};

/// Opens `ciphertext`, which ends in its 16-byte tag. Fails with `WrongTag` when
/// it, the nonce, or `additional_data` isn't what it was encrypted with.
pub fn decrypt_xchacha20_poly1305(
    key: &[u8],
    nonce: &[u8],
    additional_data: &[u8],
    ciphertext: &[u8],
) -> Result<Box<[u8]>, CryptoError> {
    let (key, nonce) = cast_key_and_nonce(key, nonce)?;
    XChaCha20Poly1305::new(&key.into())
        .decrypt(
            &nonce.into(),
            Payload {
                msg: ciphertext,
                aad: additional_data,
            },
        )
        .map(Vec::into_boxed_slice)
        .map_err(|_| CryptoError::WrongTag)
}

#[cfg(test)]
mod tests {
    use super::*;

    // draft-irtf-cfrg-xchacha-03, A.3.1.
    const KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
    const NONCE: &str = "404142434445464748494a4b4c4d4e4f5051525354555657";
    const ADDITIONAL_DATA: &str = "50515253c0c1c2c3c4c5c6c7";
    const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const CIPHERTEXT: &str = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
        731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
        2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
        21f9664c97637da9768812f615c68b13b52e";
    const TAG: &str = "c0875924c1c7987947deafd8780acf49";

    fn hex(value: &str) -> Vec<u8> {
        hex::decode(value).unwrap()
    }

    fn sealed() -> Vec<u8> {
        hex(&[CIPHERTEXT, TAG].concat())
    }

    #[test]
    fn opens_the_published_vector() {
        let opened =
            decrypt_xchacha20_poly1305(&hex(KEY), &hex(NONCE), &hex(ADDITIONAL_DATA), &sealed())
                .unwrap();
        assert_eq!(&*opened, PLAINTEXT);
    }

    #[test]
    fn refuses_any_changed_input() {
        let inputs = [hex(KEY), hex(NONCE), hex(ADDITIONAL_DATA), sealed()];
        for changed in 0..inputs.len() {
            let mut inputs = inputs.clone();
            inputs[changed][0] ^= 1;
            let [key, nonce, additional_data, sealed] = inputs;
            assert!(matches!(
                decrypt_xchacha20_poly1305(&key, &nonce, &additional_data, &sealed),
                Err(CryptoError::WrongTag)
            ));
        }
    }

    #[test]
    fn refuses_a_wrong_length() {
        let (key, nonce, data) = (hex(KEY), hex(NONCE), hex(ADDITIONAL_DATA));
        assert!(matches!(
            decrypt_xchacha20_poly1305(&key[..31], &nonce, &data, &sealed()),
            Err(CryptoError::InvalidKeyLength(32, 31))
        ));
        assert!(matches!(
            decrypt_xchacha20_poly1305(&key, &nonce[..23], &data, &sealed()),
            Err(CryptoError::InvalidNonceLength)
        ));
        assert!(matches!(
            decrypt_xchacha20_poly1305(&key, &nonce, &data, &sealed()[..15]),
            Err(CryptoError::WrongTag)
        ));
    }
}
