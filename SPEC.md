# Twin Seal v1 specification

Status: protocol definition for this library. Twin Seal v1 is not an adopted national or international standard.

Twin Seal v1 is a public authenticated encryption protocol. It uses two 256-bit keys, HKDF-SHA256, and XChaCha20-Poly1305. The Poly1305 tag is part of every blob. The Rust crate that implements this version is `twinseal`.

## 1. Primitives

An implementation MUST use these constructions and no substitutes:

1. **HKDF-SHA256** as specified in RFC 5869, with HMAC-SHA256 (RFC 2104) and SHA-256 (FIPS 180-4).
2. **AEAD_XChaCha20_Poly1305** as in draft-irtf-cfrg-xchacha (built on RFC 8439). The nonce is 24 bytes. The tag is 16 bytes and is appended to the ciphertext. This crate uses the RustCrypto `chacha20poly1305` implementation of that construction.

## 2. Sizes

| Field | Length |
| --- | --- |
| Version | 1 byte, value `0x01` |
| Each key (`key_a`, `key_b`) | 32 bytes |
| HKDF input (`key_a` then `key_b`) | 64 bytes |
| Salt | 16 bytes |
| Nonce | 24 bytes |
| Message key | 32 bytes |
| Authentication tag | 16 bytes |
| Ciphertext | same length as the plaintext |

The smallest valid blob is 57 bytes, which is an empty plaintext plus the header and the tag. A plaintext MUST be short enough for the AEAD implementation.

## 3. Keys

1. Each key MUST be exactly 32 bytes.
2. A key MUST be drawn from a cryptographic random generator. `generate_key()` uses the operating system generator (`getrandom`).
3. Both keys are required. The order is significant: alpha (`key_a` / `TWINSEAL_ALPHA`) comes before omega (`key_b` / `TWINSEAL_OMEGA`).
4. The two keys SHOULD be stored apart from the ciphertext and apart from each other.
5. A value whose length is not 32 bytes MUST be rejected before any blob is produced. Human words fail this rule.
6. Application env names are `TWINSEAL_ALPHA`, `TWINSEAL_OMEGA`, and optional `TWINSEAL_CONTEXT`.

## 4. Context

The context is a Unicode string, encoded as UTF-8 with no byte-order mark. The empty string is allowed. The same bytes MUST be used in two places:

- HKDF `info` is the 11 ASCII bytes `twinseal-v1` (`74 77 69 6e 73 65 61 6c 2d 76 31`) followed immediately by the context bytes. There is no separator.
- The AEAD associated data is the context bytes alone. The label `twinseal-v1` is not part of the associated data.

**Context length limit**: maximum 255 bytes. Contexts longer than 255 bytes are rejected.

The context is a label, such as `notes` or `app:billing`. It is not a third key. A blob opened with a different context MUST fail.

## 5. Message key

For each message, draw a fresh 16-byte salt from a cryptographic random generator.

```message_key = HKDF-SHA256(
    IKM  = key_a || key_b,
    salt = salt,
    info = "twinseal-v1" || utf8(context),
    L    = 32
)
```

`||` means raw byte concatenation. HKDF is Extract-and-Expand (RFC 5869). The salt is the HKDF salt and is also stored in the blob.

## 6. Seal

For each message, draw a fresh 24-byte nonce from a cryptographic random generator. Callers of `encrypt` cannot supply the salt or the nonce.

```sealed = XChaCha20-Poly1305-Encrypt(
    key   = message_key,
    nonce = nonce,
    aad   = utf8(context),
    plaintext = plaintext
)
```

`sealed` is `ciphertext || tag`. The tag is the last 16 bytes. Encryption MUST be rejected if either key is not 32 bytes.

The nonce MUST NOT be reused with the same message key. A new random salt and a new random nonce on every `encrypt` call satisfy that rule.

## 7. Blob

The wire format is a single byte string:

```version || salt || nonce || ciphertext || tag
```

| Offset | Length | Contents |
| --- | --- | --- |
| 0 | 1 | version `0x01` |
| 1 | 16 | salt |
| 17 | 24 | nonce |
| 41 | N | ciphertext, N = plaintext length |
| 41 + N | 16 | Poly1305 tag |

For the UTF-8 plaintext `hi` (`68 69`), N is 2. Offset 41 is the ciphertext byte for `h` (index 0). Offset 42 is the ciphertext byte for `i` (index 1). Offset 43 is the tag. Those two ciphertext bytes are the letters mixed with the XChaCha20 keystream at those indexes.

Message length is visible. The protocol adds no padding.

## 8. Open

1. If the blob is shorter than 57 bytes, or the first byte is not `0x01`, fail.
2. Split salt, nonce, and `ciphertext || tag` at the offsets in section 7.
3. Derive the message key with the same HKDF inputs.
4. Decrypt with XChaCha20-Poly1305. If the tag check fails, fail.
5. On success, return only the plaintext bytes.

A wrong key, a swapped key pair, a truncated blob, a different version, a different context, or any changed byte MUST fail and MUST NOT return plaintext. This library returns `Error::DecryptionFailed`, displayed as `decryption failed`, for all of those cases.

## 9. Text

The protocol operates on bytes. `encrypt_text` and `decrypt_text` are the UTF-8 application of the same blob. `decrypt_text` returns a string only after the tag check has succeeded.

## 10. Test vector

This vector fixes the salt and the nonce so another implementation can compare bytes. `encrypt` will not reproduce it, because `encrypt` draws a new salt and nonce.

```key_a      000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
key_b      202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
salt       000102030405060708090a0b0c0d0e0f
nonce      000102030405060708090a0b0c0d0e0f1011121314151617
context    notes
plaintext  6869
info       7477696e7365616c2d76316e6f746573
message_key eb664aa97d17896fdeb0ddd50aea6832daee2484d0d8ccf9f8f0e9b423bc8dc3
ciphertext b53d
tag        ff2836d113c8671fd6d9ed9eaec54b1d
blob       01000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f1011121314151617b53dff2836d113c8671fd6d9ed9eaec54b1d
```

`ciphertext` `b5 3d` is `h` and `i` at indexes 0 and 1. Opening this blob with the keys and context above returns `hi`.

## 11. Security properties

These properties hold when both keys are secret, each key has 256 bits of entropy, and every message uses a fresh salt and nonce.

1. Without both keys, recovering the plaintext by searching keys is a 256-bit search for the missing key. That search is not physically practical.
2. The Poly1305 tag rejects a modified blob. The opener receives no plaintext.
3. The same letter at two indexes is mixed with different keystream positions. A second encryption of the same plaintext uses a new salt and nonce, so the blob differs.
4. A blob bound to one context does not open under another context.

**Error message convention**: all decryption failures return the uniform message `decryption failed`. This prevents information leakage about which part of the operation failed (key, nonce, tag, version, or context).

These are computational properties. Twin Seal v1 is not a one-time pad, and it is not secret against an attacker who has both keys. It does not hide message length. It does not protect a machine that already holds both keys in memory. Passphrase stretching is outside this version. A human passphrase would need a memory-hard function such as Argon2id before it could stand in for a random key.

## 12. Key derivation detail

The HKDF extracts a 32-byte master key from the concatenation of both user keys. Then it expands with info (twinseal-v1 + context) and salt to produce the final message key used for XChaCha20-Poly1305. This two-step process ensures that changing either user key or the context changes the message key completely.