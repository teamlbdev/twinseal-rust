# Twin Seal

[![crates.io](https://img.shields.io/crates/v/twinseal.svg)](https://crates.io/crates/twinseal)
[![docs.rs](https://docs.rs/twinseal/badge.svg)](https://docs.rs/twinseal)

Twin Seal v1 seals a message with two independent 256-bit keys. HKDF-SHA256 mixes both keys with a fresh salt and a context string into a message key. XChaCha20-Poly1305 encrypts the plaintext and appends a Poly1305 tag.

The published crate is [`twinseal` 0.1.0](https://crates.io/crates/twinseal). The protocol definition, sizes, and the fixed test vector are in [SPEC.md](SPEC.md). This tag is [v0.1.0](https://github.com/teamlbdev/twinseal-rust/releases/tag/v0.1.0).

## Crate

```toml
[dependencies]
twinseal = "0.1.0"
```

```bash
cargo add twinseal
```

API documentation: [docs.rs/twinseal](https://docs.rs/twinseal).

## Features

- Two 32-byte keys, `key_a` and `key_b`. `generate_key` reads them from the operating system CSPRNG.
- A new 16-byte salt and a new 24-byte nonce on every seal. Callers of `encrypt` cannot reuse a nonce.
- HKDF-SHA256 (RFC 5869) input key material is `key_a || key_b`. Info is the ASCII label `twinseal-v1` followed by the context bytes.
- XChaCha20-Poly1305 associated data is the context alone. A blob opened under any other context fails.
- Context may be empty and may be at most 255 bytes. A longer context is rejected before a blob is produced.
- Wrong key, swapped keys, a truncated blob, a bad version byte, or a changed ciphertext byte all return `decryption failed`. No plaintext is returned.
- UTF-8 helpers `encrypt_text` and `decrypt_text`. The tag is checked before the bytes are decoded as text.
- Command line tools for key generation, sealing, and opening. Keys are 64 hex characters in the environment.

## Build

```bash
cargo build --release
cargo test --release
```

The library targets Rust edition 2021. Release figures below were measured with rustc 1.96.0.

## Library

```rust
use twinseal::{decrypt_text, encrypt_text, generate_key};

fn main() -> Result<(), twinseal::Error> {
    let key_a = generate_key();
    let key_b = generate_key();
    let blob = encrypt_text("hello", &key_a, &key_b, "notes")?;
    let text = decrypt_text(&blob, &key_a, &key_b, "notes")?;
    assert_eq!(text, "hello");
    Ok(())
}
```

`encrypt` and `decrypt` take raw bytes. A key whose length is not 32 bytes returns `Error::InvalidKey` and does not produce a blob.

## Command line

```bash
./scripts/gen-keys.sh > .env
./scripts/encrypt.sh "hello"
./scripts/decrypt.sh "BASE64_BLOB"
```

`encrypt` prints standard Base64 on stdout. Both tools read `TWINSEAL_ALPHA` and `TWINSEAL_OMEGA` from `.env`. `TWINSEAL_CONTEXT` defaults to `notes`. Timing is written to stderr.

The same binaries are `cargo run --release --bin gen-keys`, `--bin encrypt`, and `--bin decrypt`.

## How a message moves

![Seal on the left, open on the right, and the specification byte strip underneath](docs/seal-open.svg)

Seal draws a fresh salt and nonce, derives a message key with HKDF-SHA256, and seals the plaintext with XChaCha20-Poly1305. Open splits the same blob, derives the message key again, and checks the tag. A wrong key, a different context, or a changed byte stops at `decryption failed` and returns no plaintext.

The strip at the bottom is the specification vector for the plaintext `hi` and the context `notes`. `encrypt` will not reproduce those exact bytes, because each call draws a new salt and nonce.

## Blob

```text
version (1 byte, 0x01) || salt (16) || nonce (24) || ciphertext (same length as plaintext) || tag (16)
```

The smallest valid blob is 57 bytes, which is an empty plaintext plus the header and the tag. Message length is visible. The format does not pad.

## Tests

`cargo test --release` on 9 December 2026: 14 library tests and 1 performance test, all passed.

The library tests cover:

- Protocol name, version byte, info label, and the fixed test vector in SPEC.md
- Round trip for bytes, UTF-8 (including non-ASCII), an empty plaintext, and a 10,000-byte plaintext
- Two seals of the same plaintext differ, including the nonce field
- A repeated plaintext byte does not repeat across the ciphertext
- A wrong key, a swapped key pair, a flipped ciphertext byte, and a different context fail closed
- Keys shorter or longer than 32 bytes are rejected
- An empty context and a 255-byte context succeed; 256 bytes is rejected on seal and on open

## Benchmarks

One release run on an Apple M4 Pro (arm64), rustc 1.96.0, 9 December 2026. These are single-machine measurements, not a cross-platform guarantee.

### Batch throughput

`cargo test --release --test performance -- --nocapture`

One hundred distinct texts are sealed in one timed loop, then opened in a second timed loop. The plaintext is checked against the original.

| Set | Texts | Chars each | Total bytes | Encrypt | Decrypt | Encrypt per text | Decrypt per text | Encrypt | Decrypt |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| short | 100 | 64 | 6,400 | 0.289 ms | 0.125 ms | 2.9 us | 1.2 us | 21.13 MiB/s | 48.84 MiB/s |
| long | 100 | 100,000 | 10,000,000 | 15.596 ms | 15.201 ms | 156.0 us | 152.0 us | 611.50 MiB/s | 627.37 MiB/s |

The long-text row is the throughput figure. Short texts spend most of the time in key derivation and the call itself.

### Per-call latency

`cargo run --release --bin benchmark_load`

Each size is warmed with 200 seal-and-open pairs, then measured over 1,000 calls. The clock starts and stops around every call, so the MiB/s column is lower than the batch figure above. The three contexts run in one process, in this order. The same plaintext size gets faster as the core warms; the context string is not a different algorithm.

| Context | Chars | Encrypt | Decrypt | Encrypt | Decrypt |
| --- | ---: | ---: | ---: | ---: | ---: |
| notes | 10 | 0.010 ms | 0.005 ms | 0.97 MiB/s | 2.03 MiB/s |
| notes | 100 | 0.006 ms | 0.003 ms | 16.04 MiB/s | 36.20 MiB/s |
| notes | 500 | 0.007 ms | 0.004 ms | 71.06 MiB/s | 134.89 MiB/s |
| notes | 1,000 | 0.007 ms | 0.004 ms | 136.46 MiB/s | 223.48 MiB/s |
| billing | 10 | 0.004 ms | 0.002 ms | 2.29 MiB/s | 5.34 MiB/s |
| billing | 100 | 0.004 ms | 0.002 ms | 24.10 MiB/s | 53.85 MiB/s |
| billing | 500 | 0.004 ms | 0.002 ms | 110.75 MiB/s | 209.25 MiB/s |
| billing | 1,000 | 0.005 ms | 0.003 ms | 197.17 MiB/s | 326.63 MiB/s |
| app | 10 | 0.003 ms | 0.001 ms | 3.07 MiB/s | 7.11 MiB/s |
| app | 100 | 0.003 ms | 0.001 ms | 32.12 MiB/s | 72.01 MiB/s |
| app | 500 | 0.004 ms | 0.002 ms | 130.77 MiB/s | 247.36 MiB/s |
| app | 1,000 | 0.004 ms | 0.003 ms | 217.13 MiB/s | 358.67 MiB/s |

### Concurrent load

`cargo run --release --bin benchmark_concurrent`

Ten threads run together. Each thread performs 500 seal-and-open pairs for every combination of the sizes 10, 100, 500, and 1,000 characters and the contexts `notes`, `billing`, and `app`.

| | |
| --- | ---: |
| Threads | 10 |
| Seal calls | 60,000 |
| Open calls | 60,000 |
| Plaintext bytes per direction | 24,150,000 |
| Wall time | 79.7 ms |
| Mean encrypt | 10.0 us |
| Mean decrypt | 2.1 us |
| Encrypt throughput | 38.2 MiB/s |
| Decrypt throughput | 184.9 MiB/s |

Encrypt and decrypt throughput divide total plaintext bytes by the sum of the per-call times. Wall time is the clock from thread start through the last join.

A size sweep from 10 to 1,000 characters, in steps of 10, is `cargo run --release --bin benchmark`. Each point is the mean of 50 calls.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.

## Limits

- Both keys must stay secret. Anyone who has both keys can open every blob.
- Length is not hidden.
- A 256-bit search for one missing key is not a practical attack. This is not a one-time pad.
- Passphrase stretching is outside this version. A human passphrase is not a substitute for a random 32-byte key.
- The same salt and nonce must not be reused under the same message key. `encrypt` draws a new pair each call.
