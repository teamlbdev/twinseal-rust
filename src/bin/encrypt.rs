#[path = "support/cli_common.rs"]
mod cli_common;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use cli_common::{fail, load_config, mib_per_sec, read_input, timed_ms};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let config = load_config();
    let plaintext = read_input(&args, "pass the text as an argument, or pipe it on stdin");

    let (blob, ms) = timed_ms(|| {
        twinseal::encrypt_text(&plaintext, &config.key_a, &config.key_b, &config.context)
            .unwrap_or_else(|err| fail(&err.to_string()))
    });

    let encoded = BASE64.encode(&blob);
    let bytes = plaintext.len();
    println!("{encoded}");
    eprintln!("encrypt_ms={ms:.3}");
    eprintln!("plaintext_bytes={bytes}");
    eprintln!("blob_bytes={}", blob.len());
    eprintln!("encrypt_mib_s={:.2}", mib_per_sec(bytes, ms));
}
