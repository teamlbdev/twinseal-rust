#[path = "support/cli_common.rs"]
mod cli_common;

use cli_common::load_config;
use std::time::Instant;
use twinseal::{decrypt_text, encrypt_text};

fn main() {
    let config = load_config();
    let contexts = vec!["notes", "billing", "app"];

    // Test sizes: 10, 100, 500, 1000
    let sizes: Vec<usize> = vec![10, 100, 500, 1000];
    let iterations = 1000;

    println!("Twin Seal Load Benchmark");
    println!("========================");
    println!("Iterations per size: {}", iterations);
    println!("Contexts: {:?}", contexts);
    println!();

    for context in &contexts {
        println!("=== Context: '{}' ===", context);
        println!("Size (chars) | Avg Encrypt (ms) | Avg Decrypt (ms) | Encrypt MiB/s | Decrypt MiB/s | Total Time (ms)");
        println!("-------------|-------------------|-------------------|---------------|---------------|----------------");

        for &size in &sizes {
            // Create test text
            let text: String = (0..size).map(|_| 'a').collect();

            for _ in 0..200 {
                let blob = encrypt_text(&text, &config.key_a, &config.key_b, context).unwrap();
                decrypt_text(&blob, &config.key_a, &config.key_b, context).unwrap();
            }

            let mut encrypt_total_ms: f64 = 0.0;
            let mut decrypt_total_ms: f64 = 0.0;

            // Do iterations and measure
            for _ in 0..iterations {
                // Encrypt
                let start = Instant::now();
                let blob = encrypt_text(&text, &config.key_a, &config.key_b, context).unwrap();
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                encrypt_total_ms += ms;

                // Decrypt
                let start = Instant::now();
                let _ = decrypt_text(&blob, &config.key_a, &config.key_b, context);
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                decrypt_total_ms += ms;
            }

            let avg_encrypt_ms = encrypt_total_ms / iterations as f64;
            let avg_decrypt_ms = decrypt_total_ms / iterations as f64;

            let encrypt_mib = (size as f64 / (avg_encrypt_ms / 1_000.0)) / (1024.0 * 1024.0);
            let decrypt_mib = (size as f64 / (avg_decrypt_ms / 1_000.0)) / (1024.0 * 1024.0);

            let total_ms = avg_encrypt_ms + avg_decrypt_ms;

            println!(
                "{:12} | {:18.3} | {:18.3} | {:13.2} | {:13.2} | {:15.2}",
                size, avg_encrypt_ms, avg_decrypt_ms, encrypt_mib, decrypt_mib, total_ms
            );
        }
        println!();
    }
}
