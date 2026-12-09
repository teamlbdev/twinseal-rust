//! Twin Seal v1: HKDF mixes two 256-bit keys, XChaCha20-Poly1305 seals the message.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;

pub const PROTOCOL_NAME: &str = "Twin Seal";
pub const VERSION: u8 = 1;
pub const SALT_LENGTH: usize = 16;
pub const NONCE_LENGTH: usize = 24;
pub const KEY_LENGTH: usize = 32;
pub const TAG_LENGTH: usize = 16;
pub const HEADER_LENGTH: usize = 1 + SALT_LENGTH + NONCE_LENGTH;
pub const INFO_LABEL: &[u8] = b"twinseal-v1";

const MIN_BLOB_LENGTH: usize = HEADER_LENGTH + TAG_LENGTH;

/// Which of the two keys failed the length check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyId {
    A,
    B,
}

/// A key was the wrong length, or the blob could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidKey(KeyId),
    DecryptionFailed,
    InvalidUtf8,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidKey(KeyId::A) => write!(f, "key_a must be exactly 32 bytes"),
            Error::InvalidKey(KeyId::B) => write!(f, "key_b must be exactly 32 bytes"),
            Error::DecryptionFailed => write!(f, "decryption failed"),
            Error::InvalidUtf8 => write!(f, "plaintext is not valid UTF-8"),
        }
    }
}

impl std::error::Error for Error {}

/// Return a new 32-byte key from the operating system's random source.
pub fn generate_key() -> [u8; KEY_LENGTH] {
    random_bytes()
}

/// Seal plaintext bytes. The blob is version, salt, nonce, ciphertext, and tag.
pub fn encrypt(
    plaintext: &[u8],
    key_a: &[u8],
    key_b: &[u8],
    context: &str,
) -> Result<Vec<u8>, Error> {
    let key_a = require_key(key_a, KeyId::A)?;
    let key_b = require_key(key_b, KeyId::B)?;
    let context = require_context(context)?;
    let salt: [u8; SALT_LENGTH] = random_bytes();
    let nonce: [u8; NONCE_LENGTH] = random_bytes();
    seal(plaintext, &key_a, &key_b, context, &salt, &nonce)
}

/// Open a blob. A wrong key, a bad context, or a tampered byte returns [`Error::DecryptionFailed`].
pub fn decrypt(blob: &[u8], key_a: &[u8], key_b: &[u8], context: &str) -> Result<Vec<u8>, Error> {
    let key_a = require_key(key_a, KeyId::A)?;
    let key_b = require_key(key_b, KeyId::B)?;
    let context = require_context(context)?;
    let (salt, nonce, sealed) = split_blob(blob)?;
    let message_key = derive_message_key(&key_a, &key_b, salt, context);
    let cipher = XChaCha20Poly1305::new_from_slice(&message_key).expect("message key is 32 bytes");
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .decrypt(
            xnonce,
            Payload {
                msg: sealed,
                aad: context,
            },
        )
        .map_err(|_| Error::DecryptionFailed)
}

/// UTF-8 encode text and seal it.
pub fn encrypt_text(
    text: &str,
    key_a: &[u8],
    key_b: &[u8],
    context: &str,
) -> Result<Vec<u8>, Error> {
    encrypt(text.as_bytes(), key_a, key_b, context)
}

/// Open a blob and UTF-8 decode the plaintext.
pub fn decrypt_text(
    blob: &[u8],
    key_a: &[u8],
    key_b: &[u8],
    context: &str,
) -> Result<String, Error> {
    let plaintext = decrypt(blob, key_a, key_b, context)?;
    String::from_utf8(plaintext).map_err(|_| Error::InvalidUtf8)
}

// --- WASM bindings (used by @twinseal/core). Errors are a single string so
// JS callers cannot tell which check failed. ---
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn wasm_generate_key() -> Vec<u8> {
    generate_key().to_vec()
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn wasm_encrypt(
    plaintext: &[u8],
    key_a: &[u8],
    key_b: &[u8],
    context: &str,
) -> Result<Vec<u8>, String> {
    if !valid_context(context) {
        return Err("decryption failed".to_string());
    }
    encrypt(plaintext, key_a, key_b, context).map_err(|e| e.to_string())
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn wasm_decrypt(
    blob: &[u8],
    key_a: &[u8],
    key_b: &[u8],
    context: &str,
) -> Result<Vec<u8>, String> {
    if !valid_context(context) {
        return Err("decryption failed".to_string());
    }
    decrypt(blob, key_a, key_b, context).map_err(|_| "decryption failed".to_string())
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn wasm_seal_for_vector(
    plaintext: &[u8],
    key_a: &[u8],
    key_b: &[u8],
    context: &str,
    salt: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, String> {
    if !valid_context(context) {
        return Err("decryption failed".to_string());
    }
    let key_a = require_key(key_a, KeyId::A).map_err(|e| e.to_string())?;
    let key_b = require_key(key_b, KeyId::B).map_err(|e| e.to_string())?;
    seal(plaintext, &key_a, &key_b, context.as_bytes(), salt, nonce).map_err(|e| e.to_string())
}

#[cfg(target_arch = "wasm32")]
fn valid_context(context: &str) -> bool {
    require_context(context).is_ok()
}

fn require_context(context: &str) -> Result<&[u8], Error> {
    let bytes = context.as_bytes();
    if bytes.len() > 255 {
        return Err(Error::DecryptionFailed);
    }
    Ok(bytes)
}

fn require_key(key: &[u8], id: KeyId) -> Result<[u8; KEY_LENGTH], Error> {
    let mut out = [0u8; KEY_LENGTH];
    if key.len() != KEY_LENGTH {
        return Err(Error::InvalidKey(id));
    }
    out.copy_from_slice(key);
    Ok(out)
}

fn derive_message_key(
    key_a: &[u8; KEY_LENGTH],
    key_b: &[u8; KEY_LENGTH],
    salt: &[u8],
    context: &[u8],
) -> [u8; KEY_LENGTH] {
    let mut ikm = [0u8; KEY_LENGTH * 2];
    ikm[..KEY_LENGTH].copy_from_slice(key_a);
    ikm[KEY_LENGTH..].copy_from_slice(key_b);
    let mut info = Vec::with_capacity(INFO_LABEL.len() + context.len());
    info.extend_from_slice(INFO_LABEL);
    info.extend_from_slice(context);
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut okm = [0u8; KEY_LENGTH];
    hk.expand(&info, &mut okm)
        .expect("32-byte HKDF output is within the RFC 5869 limit");
    okm
}

fn seal(
    plaintext: &[u8],
    key_a: &[u8; KEY_LENGTH],
    key_b: &[u8; KEY_LENGTH],
    context: &[u8],
    salt: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, Error> {
    let message_key = derive_message_key(key_a, key_b, salt, context);
    let cipher = XChaCha20Poly1305::new_from_slice(&message_key).expect("message key is 32 bytes");
    let xnonce = XNonce::from_slice(nonce);
    let sealed = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad: context,
            },
        )
        .expect("XChaCha20-Poly1305 accepts a 24-byte nonce");
    let mut blob = Vec::with_capacity(HEADER_LENGTH + sealed.len());
    blob.push(VERSION);
    blob.extend_from_slice(salt);
    blob.extend_from_slice(nonce);
    blob.extend_from_slice(&sealed);
    Ok(blob)
}

fn split_blob(blob: &[u8]) -> Result<(&[u8], &[u8], &[u8]), Error> {
    if blob.len() < MIN_BLOB_LENGTH || blob[0] != VERSION {
        return Err(Error::DecryptionFailed);
    }
    let salt_end = 1 + SALT_LENGTH;
    let salt = &blob[1..salt_end];
    let nonce = &blob[salt_end..HEADER_LENGTH];
    let sealed = &blob[HEADER_LENGTH..];
    Ok((salt, nonce, sealed))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).expect("operating system random source");
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR_BLOB: &[u8] = &[
        0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0xb5, 0x3d, 0xff, 0x28,
        0x36, 0xd1, 0x13, 0xc8, 0x67, 0x1f, 0xd6, 0xd9, 0xed, 0x9e, 0xae, 0xc5, 0x4b, 0x1d,
    ];

    fn vector_keys() -> ([u8; 32], [u8; 32], [u8; 16], [u8; 24]) {
        let mut key_a = [0u8; 32];
        let mut key_b = [0u8; 32];
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        for (i, byte) in key_a.iter_mut().enumerate() {
            *byte = i as u8;
        }
        for (i, byte) in key_b.iter_mut().enumerate() {
            *byte = (i + 32) as u8;
        }
        for (i, byte) in salt.iter_mut().enumerate() {
            *byte = i as u8;
        }
        for (i, byte) in nonce.iter_mut().enumerate() {
            *byte = i as u8;
        }
        (key_a, key_b, salt, nonce)
    }

    #[test]
    fn spec_identity() {
        assert_eq!(PROTOCOL_NAME, "Twin Seal");
        assert_eq!(VERSION, 1);
        assert_eq!(INFO_LABEL, b"twinseal-v1");
        assert_eq!(HEADER_LENGTH, 41);
    }

    #[test]
    fn spec_test_vector() {
        let (key_a, key_b, salt, nonce) = vector_keys();
        let blob = seal(b"hi", &key_a, &key_b, b"notes", &salt, &nonce).unwrap();
        assert_eq!(blob, VECTOR_BLOB);
        assert_eq!(
            &blob[HEADER_LENGTH..HEADER_LENGTH + 2],
            &VECTOR_BLOB[HEADER_LENGTH..HEADER_LENGTH + 2]
        );
        assert_eq!(
            decrypt(VECTOR_BLOB, &key_a, &key_b, "notes").unwrap(),
            b"hi"
        );
    }

    #[test]
    fn round_trip_bytes_and_text() {
        let key_a = generate_key();
        let key_b = generate_key();
        let blob = encrypt(b"hi", &key_a, &key_b, "notes").unwrap();
        assert_eq!(decrypt(&blob, &key_a, &key_b, "notes").unwrap(), b"hi");
        let text = encrypt_text("hi", &key_a, &key_b, "notes").unwrap();
        assert_eq!(decrypt_text(&text, &key_a, &key_b, "notes").unwrap(), "hi");
        let empty = encrypt(b"", &key_a, &key_b, "notes").unwrap();
        assert_eq!(decrypt(&empty, &key_a, &key_b, "notes").unwrap(), b"");
        let unicode = encrypt_text("héllo", &key_a, &key_b, "notes").unwrap();
        assert_eq!(
            decrypt_text(&unicode, &key_a, &key_b, "notes").unwrap(),
            "héllo"
        );
    }

    #[test]
    fn hi_ciphertext_occupies_two_index_positions() {
        let key_a = generate_key();
        let key_b = generate_key();
        let blob = encrypt_text("hi", &key_a, &key_b, "notes").unwrap();
        assert_eq!(blob.len(), HEADER_LENGTH + 2 + TAG_LENGTH);
        assert_eq!(decrypt_text(&blob, &key_a, &key_b, "notes").unwrap(), "hi");
    }

    #[test]
    fn repeated_letter_does_not_repeat_across_the_ciphertext() {
        let key_a = generate_key();
        let key_b = generate_key();
        let plaintext = [b'h'; 64];
        let blob = encrypt(&plaintext, &key_a, &key_b, "notes").unwrap();
        let ciphertext = &blob[HEADER_LENGTH..HEADER_LENGTH + plaintext.len()];
        assert!(ciphertext.iter().any(|byte| *byte != ciphertext[0]));
    }

    #[test]
    fn same_plaintext_encrypts_to_different_blobs() {
        let key_a = generate_key();
        let key_b = generate_key();
        let first = encrypt(b"hi", &key_a, &key_b, "notes").unwrap();
        let second = encrypt(b"hi", &key_a, &key_b, "notes").unwrap();
        assert_ne!(first, second);
        let nonce_start = 1 + SALT_LENGTH;
        assert_ne!(
            &first[nonce_start..HEADER_LENGTH],
            &second[nonce_start..HEADER_LENGTH]
        );
        assert_eq!(decrypt(&first, &key_a, &key_b, "notes").unwrap(), b"hi");
        assert_eq!(decrypt(&second, &key_a, &key_b, "notes").unwrap(), b"hi");
    }

    #[test]
    fn wrong_key_fails_closed() {
        let key_a = generate_key();
        let key_b = generate_key();
        let blob = encrypt(b"hi", &key_a, &key_b, "notes").unwrap();
        let other = generate_key();
        assert_eq!(
            decrypt(&blob, &other, &key_b, "notes"),
            Err(Error::DecryptionFailed)
        );
        assert_eq!(
            decrypt(&blob, &key_a, &other, "notes"),
            Err(Error::DecryptionFailed)
        );
        assert_eq!(
            decrypt(&blob, &key_b, &key_a, "notes"),
            Err(Error::DecryptionFailed)
        );
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let key_a = generate_key();
        let key_b = generate_key();
        let mut blob = encrypt(b"hi", &key_a, &key_b, "notes").unwrap();
        blob[HEADER_LENGTH] ^= 0x01;
        assert_eq!(
            decrypt(&blob, &key_a, &key_b, "notes"),
            Err(Error::DecryptionFailed)
        );
    }

    #[test]
    fn context_mismatch_fails_closed() {
        let key_a = generate_key();
        let key_b = generate_key();
        let blob = encrypt(b"hi", &key_a, &key_b, "notes").unwrap();
        assert_eq!(
            decrypt(&blob, &key_a, &key_b, "app:billing"),
            Err(Error::DecryptionFailed)
        );
        assert_eq!(decrypt(&blob, &key_a, &key_b, "notes").unwrap(), b"hi");
    }

    #[test]
    fn short_and_non_matching_keys_are_rejected() {
        let full = [b'k'; 32];
        let cases: [&[u8]; 5] = [b"key1", b"", &[b'k'; 31], &[b'k'; 33], &full];
        for (index, key) in cases.iter().enumerate() {
            if index == 4 {
                continue;
            }
            assert!(matches!(
                encrypt(b"hi", key, &full, "notes"),
                Err(Error::InvalidKey(KeyId::A))
            ));
            assert!(matches!(
                encrypt(b"hi", &full, key, "notes"),
                Err(Error::InvalidKey(KeyId::B))
            ));
        }
    }

    #[test]
    fn empty_plaintext_round_trip() {
        let key_a = generate_key();
        let key_b = generate_key();
        let blob = encrypt(b"", &key_a, &key_b, "notes").unwrap();
        assert_eq!(decrypt(&blob, &key_a, &key_b, "notes").unwrap(), b"");
    }

    #[test]
    fn very_long_plaintext() {
        let key_a = generate_key();
        let key_b = generate_key();
        let plaintext = vec![b'a'; 10_000];
        let blob = encrypt(&plaintext, &key_a, &key_b, "notes").unwrap();
        assert_eq!(blob.len(), HEADER_LENGTH + plaintext.len() + TAG_LENGTH);
        assert_eq!(decrypt(&blob, &key_a, &key_b, "notes").unwrap(), plaintext);
    }

    #[test]
    fn zero_key_round_trip() {
        let key_a = [0u8; 32];
        let key_b = [0u8; 32];
        let blob = encrypt(b"test", &key_a, &key_b, "notes").unwrap();
        assert_eq!(decrypt(&blob, &key_a, &key_b, "notes").unwrap(), b"test");
    }

    #[test]
    fn context_boundary_values() {
        let key_a = generate_key();
        let key_b = generate_key();
        // Empty context should work
        let blob = encrypt(b"hi", &key_a, &key_b, "").unwrap();
        assert_eq!(decrypt(&blob, &key_a, &key_b, "").unwrap(), b"hi");
        // Non-empty context works
        let blob2 = encrypt(b"hi", &key_a, &key_b, "long_context_string").unwrap();
        assert_eq!(
            decrypt(&blob2, &key_a, &key_b, "long_context_string").unwrap(),
            b"hi"
        );
        // 255 bytes is the maximum. 256 bytes is rejected on both seal and open.
        let max_context = "c".repeat(255);
        let blob3 = encrypt(b"hi", &key_a, &key_b, &max_context).unwrap();
        assert_eq!(
            decrypt(&blob3, &key_a, &key_b, &max_context).unwrap(),
            b"hi"
        );
        let too_long = "c".repeat(256);
        assert_eq!(
            encrypt(b"hi", &key_a, &key_b, &too_long),
            Err(Error::DecryptionFailed)
        );
        assert_eq!(
            decrypt(&blob3, &key_a, &key_b, &too_long),
            Err(Error::DecryptionFailed)
        );
    }
}
