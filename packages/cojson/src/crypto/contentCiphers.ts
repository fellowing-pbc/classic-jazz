import { base64URLtoBytes } from "../base64url.js";

/**
 * A content cipher fixes how transactions and keys are encrypted with a read
 * key. 0 is XSalsa20, the one this build writes. 1 is XChaCha20-Poly1305, which
 * it only reads. These numbers are apart from the sealing suites'. Both are
 * frozen in crates/cojson-core/FORMAT-V2.md.
 */
export type ContentCipher = 0 | 1;

const CIPHER_0_PREFIX = "encrypted_U";
const CIPHER_1_PREFIX = "encrypted_1_U";

/** The text of an encrypted value: its cipher's prefix, then base64url. */
export type EncryptedText =
  | `${typeof CIPHER_0_PREFIX}${string}`
  | `${typeof CIPHER_1_PREFIX}${string}`;

export function parseEncryptedText(encrypted: string): {
  cipher: ContentCipher;
  ciphertext: Uint8Array;
} {
  if (encrypted.startsWith(CIPHER_0_PREFIX)) {
    return {
      cipher: 0,
      ciphertext: base64URLtoBytes(encrypted.substring(CIPHER_0_PREFIX.length)),
    };
  }
  if (encrypted.startsWith(CIPHER_1_PREFIX)) {
    return {
      cipher: 1,
      ciphertext: base64URLtoBytes(encrypted.substring(CIPHER_1_PREFIX.length)),
    };
  }
  throw new Error("Encrypted with a cipher this build doesn't know");
}
