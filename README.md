# Twin Seal v1 – Rust cryptography library

Twin Seal v1 provides authenticated encryption using two 256-bit keys, HKDF-SHA256 key derivation, and XChaCha20-Poly1305.

## Features

- Two 32-byte keys: `key_a` (alpha) and `key_b` (omega)
- HKDF-SHA256 derives a fresh 32-byte message key per message
- XChaCha20-Poly1305 AEAD with 24-byte nonce and 16-byte tag
- Context binding: same context required to open a blob; different contexts fail
- Context length limit: maximum 255 bytes; longer contexts are rejected
- Uniform error message: all decryption failures return `decryption failed` (prevents information leakage)
- Fresh nonce: random 24-byte nonce per message; reuse with same key fails

## Usage

```rust
use twinseal::{encrypt_text, decrypt_text, generate_key};

let key_a = generate_key();
let key_b = generate_key();
let blob = encrypt_text("hello", &key_a, &key_b, "notes");
let text = decrypt_text(&blob, &key_a, &key_b, "notes");
// text == "hello"
```

Full documentation, test vectors, and edge case details are in [SPEC.md](SPEC.md).

## Limits

- Message length is visible in the blob
- A machine holding both keys in memory can decrypt
- Passphrase wrapping is out of scope; random 32-byte keys are the default
- Context length: maximum 255 bytes
- Error messages: all decryption failures return `decryption failed`
