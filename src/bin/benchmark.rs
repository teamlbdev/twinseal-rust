#[path = "support/cli_common.rs"]
mod cli_common;

use cli_common::load_config;
use twinseal::{decrypt_text, encrypt_text};

fn main() {
    let config = load_config();
    let contexts = vec!["notes", "billing"];

    println!("Twin Seal Benchmark");
    println!("===================");
    println!("Contexts: {:?}", contexts);
    println!();

    // Test sizes from 10 to 1000 chars
    let sizes: Vec<usize> = (10..=1000).step_by(10).collect();

    for context in &contexts {
        println!("=== Context: '{}' ===", context);
        println!("Size (chars) | Encrypt (ms) | Decrypt (ms) | Encrypt MiB/s | Decrypt MiB/s");
        println!("-------------|--------------|--------------|---------------|--------------");

        for &size in &sizes {
            let text: String = (0..size).map(|_| 'a').collect();

            let iterations = 50u32;
            let _ = encrypt_text(&text, &config.key_a, &config.key_b, context).unwrap();

            let start = std::time::Instant::now();
            let mut blob = Vec::new();
            for _ in 0..iterations {
                blob = encrypt_text(&text, &config.key_a, &config.key_b, context).unwrap();
            }
            let encrypt_ms = start.elapsed().as_secs_f64() * 1000.0 / f64::from(iterations);

            let start = std::time::Instant::now();
            for _ in 0..iterations {
                let _ = decrypt_text(&blob, &config.key_a, &config.key_b, context).unwrap();
            }
            let decrypt_ms = start.elapsed().as_secs_f64() * 1000.0 / f64::from(iterations);

            let encrypt_mib = (size as f64 / (encrypt_ms / 1_000.0)) / (1024.0 * 1024.0);
            let decrypt_mib = (size as f64 / (decrypt_ms / 1_000.0)) / (1024.0 * 1024.0);

            println!(
                "{:12} | {:12.3} | {:12.3} | {:12.2} | {:12.2}",
                size, encrypt_ms, decrypt_ms, encrypt_mib, decrypt_mib
            );
        }
        println!();
    }
}
