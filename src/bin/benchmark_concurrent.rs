#[path = "support/cli_common.rs"]
mod cli_common;

use cli_common::load_config;
use std::time::Instant;
use twinseal::{decrypt_text, encrypt_text};

// Test configuration
const SIZES: &[usize] = &[10, 100, 500, 1000];
const CONTEXTS: &[&str] = &["notes", "billing", "app"];
const ITERATIONS_PER_VU: usize = 500; // per virtual user
const NUM_VUS: usize = 10; // concurrent virtual users

fn main() {
    let config = load_config();

    println!("Twin Seal Concurrent Benchmark");
    println!("=================================");
    println!("Virtual users (VUs): {}", NUM_VUS);
    println!("Iterations per VU: {}", ITERATIONS_PER_VU);
    println!(
        "Total iterations: {} x {} = {}",
        NUM_VUS,
        ITERATIONS_PER_VU,
        NUM_VUS * ITERATIONS_PER_VU
    );
    println!("Text sizes: {:?}", SIZES);
    println!("Contexts: {:?}", CONTEXTS);
    println!();

    let key_a = config.key_a;
    let key_b = config.key_b;
    let started = Instant::now();
    let mut handles = Vec::with_capacity(NUM_VUS);

    for _ in 0..NUM_VUS {
        let handle = std::thread::spawn(move || {
            let mut encrypt_us: u128 = 0;
            let mut decrypt_us: u128 = 0;

            for &size in SIZES {
                for context in CONTEXTS {
                    let text: String = (0..size).map(|_| 'a').collect();

                    for _ in 0..ITERATIONS_PER_VU {
                        let start = Instant::now();
                        let blob = encrypt_text(&text, &key_a, &key_b, context).unwrap();
                        encrypt_us += start.elapsed().as_micros();

                        let start = Instant::now();
                        decrypt_text(&blob, &key_a, &key_b, context).unwrap();
                        decrypt_us += start.elapsed().as_micros();
                    }
                }
            }

            (encrypt_us, decrypt_us)
        });
        handles.push(handle);
    }

    let mut total_encrypt_us: u128 = 0;
    let mut total_decrypt_us: u128 = 0;
    for handle in handles {
        let (encrypt_us, decrypt_us) = handle.join().unwrap();
        total_encrypt_us += encrypt_us;
        total_decrypt_us += decrypt_us;
    }
    let wall_ms = started.elapsed().as_secs_f64() * 1_000.0;

    let total_ops = NUM_VUS * ITERATIONS_PER_VU * SIZES.len() * CONTEXTS.len();
    let total_chars: usize =
        SIZES.iter().sum::<usize>() * CONTEXTS.len() * ITERATIONS_PER_VU * NUM_VUS;
    let total_ops_f64 = total_ops as f64;

    let avg_encrypt_us = total_encrypt_us as f64 / total_ops_f64;
    let avg_decrypt_us = total_decrypt_us as f64 / total_ops_f64;
    let encrypt_mib =
        (total_chars as f64 / (total_encrypt_us as f64 / 1_000_000.0)) / (1024.0 * 1024.0);
    let decrypt_mib =
        (total_chars as f64 / (total_decrypt_us as f64 / 1_000_000.0)) / (1024.0 * 1024.0);

    println!();
    println!("=== Results Summary ===");
    println!("Total operations: {}", total_ops);
    println!("Total chars processed: {}", total_chars);
    println!("Wall time: {:.1} ms", wall_ms);
    println!("Average encrypt time per op: {:.1} us", avg_encrypt_us);
    println!("Average decrypt time per op: {:.1} us", avg_decrypt_us);
    println!("Encrypt throughput: {:.1} MiB/s", encrypt_mib);
    println!("Decrypt throughput: {:.1} MiB/s", decrypt_mib);
}
