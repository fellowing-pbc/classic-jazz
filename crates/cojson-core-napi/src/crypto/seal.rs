use cojson_core::crypto::seal as seal_crypto;
use cojson_core::crypto::suite_seal as suite_seal_crypto;
use napi::bindgen_prelude::Uint8Array;
use napi_derive::napi;

/// NAPI-exposed function for sealing a message using X25519 + XSalsa20-Poly1305.
/// Provides authenticated encryption with perfect forward secrecy.
/// - `message`: Raw bytes to seal
/// - `sender_secret`: Base58-encoded sender's private key with "sealerSecret_z" prefix
/// - `recipient_id`: Base58-encoded recipient's public key with "sealer_z" prefix
/// - `nonce_material`: Raw bytes used to generate the nonce
/// Returns sealed bytes or throws JsError if sealing fails.
#[napi]
pub fn seal(
  message: &[u8],
  sender_secret: String,
  recipient_id: String,
  nonce_material: &[u8],
) -> napi::Result<Uint8Array> {
  seal_crypto::seal(message, &sender_secret, &recipient_id, nonce_material)
    .map(|sealed| sealed.into())
    .map_err(|e| napi::Error::new(napi::Status::GenericFailure, e.to_string()))
}

/// NAPI-exposed function for unsealing a message using X25519 + XSalsa20-Poly1305.
/// Provides authenticated decryption with perfect forward secrecy.
/// - `sealed_message`: The sealed bytes to decrypt
/// - `recipient_secret`: Base58-encoded recipient's private key with "sealerSecret_z" prefix
/// - `sender_id`: Base58-encoded sender's public key with "sealer_z" prefix
/// - `nonce_material`: Raw bytes used to generate the nonce (must match sealing)
/// Returns unsealed bytes or throws JsError if unsealing fails.
#[napi]
pub fn unseal(
  sealed_message: &[u8],
  recipient_secret: String,
  sender_id: String,
  nonce_material: &[u8],
) -> napi::Result<Uint8Array> {
  seal_crypto::unseal(
    sealed_message,
    &recipient_secret,
    &sender_id,
    nonce_material,
  )
  .map(|unsealed| unsealed.into())
  .map_err(|e| napi::Error::new(napi::Status::GenericFailure, e.to_string()))
}

/// NAPI-exposed function for sealing a message for a group (anonymous box pattern).
/// Uses an ephemeral key pair, so no sender authentication is provided.
/// - `message`: Raw bytes to seal
/// - `recipient_id`: Base58-encoded recipient's public key with "sealer_z" prefix (the group's sealer)
/// - `nonce_material`: Raw bytes used to generate the nonce
/// Returns ephemeral_public_key (32 bytes) || ciphertext, or throws error if sealing fails.
#[napi(js_name = "sealForGroup")]
pub fn seal_for_group(
  message: &[u8],
  recipient_id: String,
  nonce_material: &[u8],
) -> napi::Result<Uint8Array> {
  seal_crypto::seal_for_group(message, &recipient_id, nonce_material)
    .map(|sealed| sealed.into())
    .map_err(|e| napi::Error::new(napi::Status::GenericFailure, e.to_string()))
}

/// NAPI-exposed function for unsealing a message sealed for a group (anonymous box pattern).
/// Extracts the ephemeral public key and decrypts the message.
/// - `sealed_message`: ephemeral_public_key (32 bytes) || ciphertext
/// - `recipient_secret`: Base58-encoded recipient's private key with "sealerSecret_z" prefix
/// - `nonce_material`: Raw bytes used to generate the nonce (must match sealing)
/// Returns unsealed bytes or throws error if unsealing fails.
#[napi(js_name = "unsealForGroup")]
pub fn unseal_for_group(
  sealed_message: &[u8],
  recipient_secret: String,
  nonce_material: &[u8],
) -> napi::Result<Uint8Array> {
  seal_crypto::unseal_for_group(sealed_message, &recipient_secret, nonce_material)
    .map(|unsealed| unsealed.into())
    .map_err(|e| napi::Error::new(napi::Status::GenericFailure, e.to_string()))
}

fn to_napi_error(e: cojson_core::crypto::error::CryptoError) -> napi::Error {
  napi::Error::new(napi::Status::GenericFailure, e.to_string())
}

/// NAPI-exposed function for a suite's public key for a 32-byte secret seed.
#[napi(js_name = "suiteSealerPublicKey")]
pub fn suite_sealer_public_key(suite: u8, secret_seed: &[u8]) -> napi::Result<Uint8Array> {
  suite_seal_crypto::suite_sealer_public_key(suite, secret_seed)
    .map(|key| key.into())
    .map_err(to_napi_error)
}

/// NAPI-exposed function for sealing a message to a member with a suite, from the sender's sealer key.
/// Returns suite (1 byte) || the suite's own bytes. See cojson-core/FORMAT-V2.md.
#[napi(js_name = "suiteSeal")]
pub fn suite_seal(
  suite: u8,
  message: &[u8],
  sender_secret: String,
  recipient_id: String,
  recipient_suite_public_key: &[u8],
  nonce_material: &[u8],
) -> napi::Result<Uint8Array> {
  suite_seal_crypto::suite_seal(
    suite,
    message,
    &sender_secret,
    &recipient_id,
    recipient_suite_public_key,
    nonce_material,
  )
  .map(|sealed| sealed.into())
  .map_err(to_napi_error)
}

/// NAPI-exposed function for opening a seal made by `suiteSeal`.
#[napi(js_name = "suiteUnseal")]
pub fn suite_unseal(
  sealed_message: &[u8],
  recipient_secret: String,
  recipient_suite_seed: &[u8],
  sender_id: String,
  nonce_material: &[u8],
) -> napi::Result<Uint8Array> {
  suite_seal_crypto::suite_unseal(
    sealed_message,
    &recipient_secret,
    recipient_suite_seed,
    &sender_id,
    nonce_material,
  )
  .map(|unsealed| unsealed.into())
  .map_err(to_napi_error)
}

/// NAPI-exposed function for sealing a message to a group's suite key, with no sender.
#[napi(js_name = "suiteSealForGroup")]
pub fn suite_seal_for_group(
  suite: u8,
  message: &[u8],
  recipient_suite_public_key: &[u8],
  nonce_material: &[u8],
) -> napi::Result<Uint8Array> {
  suite_seal_crypto::suite_seal_for_group(
    suite,
    message,
    recipient_suite_public_key,
    nonce_material,
  )
  .map(|sealed| sealed.into())
  .map_err(to_napi_error)
}

/// NAPI-exposed function for opening a seal made by `suiteSealForGroup`.
#[napi(js_name = "suiteUnsealForGroup")]
pub fn suite_unseal_for_group(
  sealed_message: &[u8],
  recipient_suite_seed: &[u8],
  nonce_material: &[u8],
) -> napi::Result<Uint8Array> {
  suite_seal_crypto::suite_unseal_for_group(sealed_message, recipient_suite_seed, nonce_material)
    .map(|unsealed| unsealed.into())
    .map_err(to_napi_error)
}
