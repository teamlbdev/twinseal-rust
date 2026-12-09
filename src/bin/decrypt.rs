#[path = "support/cli_common.rs"]
mod cli_common;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use cli_common::{fail, load_config, mib_per_sec, read_input, timed_ms};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let config = load_config();
    let encoded = read_input(
        &args,
        "pass the base64 ciphertext as an argument, or pipe it on stdin",
    );
    let cleaned: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    let blob = BASE64
        .decode(cleaned.as_bytes())
        .unwrap_or_else(|err| fail(&format!("ciphertext is not valid base64: {err}")));

    let (plaintext, ms) = timed_ms(|| {
        twinseal::decrypt_text(&blob, &config.key_a, &config.key_b, &config.context)
            .unwrap_or_else(|err| fail(&err.to_string()))
    });

    let bytes = plaintext.len();
    println!("{plaintext}");
    eprintln!("decrypt_ms={ms:.3}");
    eprintln!("plaintext_bytes={bytes}");
    eprintln!("blob_bytes={}", blob.len());
    eprintln!("decrypt_mib_s={:.2}", mib_per_sec(bytes, ms));
}
