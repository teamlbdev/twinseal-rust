#![allow(dead_code)]

use std::env;
use std::io::{self, Read};
use std::path::Path;
use std::process;
use std::time::Instant;

use twinseal::KEY_LENGTH;

pub struct Config {
    pub key_a: [u8; KEY_LENGTH],
    pub key_b: [u8; KEY_LENGTH],
    pub context: String,
}

pub fn load_config() -> Config {
    if Path::new(".env").exists() {
        if let Err(err) = dotenvy::from_filename(".env") {
            fail(&format!("failed to read .env: {err}"));
        }
    } else {
        let _ = dotenvy::dotenv();
    }

    let key_a = parse_hex_key("TWINSEAL_ALPHA", required_var("TWINSEAL_ALPHA"));
    let key_b = parse_hex_key("TWINSEAL_OMEGA", required_var("TWINSEAL_OMEGA"));
    let context = env::var("TWINSEAL_CONTEXT").unwrap_or_else(|_| "notes".to_string());
    Config {
        key_a,
        key_b,
        context,
    }
}

pub fn read_input(args: &[String], empty_hint: &str) -> String {
    if args.len() > 1 {
        return args[1..].join(" ");
    }
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .unwrap_or_else(|err| fail(&format!("failed to read stdin: {err}")));
    let text = buf.trim_end_matches(['\r', '\n']).to_string();
    if text.is_empty() {
        fail(empty_hint);
    }
    text
}

pub fn timed_ms<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let started = Instant::now();
    let value = f();
    (value, started.elapsed().as_secs_f64() * 1_000.0)
}

pub fn mib_per_sec(bytes: usize, ms: f64) -> f64 {
    if ms <= 0.0 {
        return 0.0;
    }
    (bytes as f64 / (ms / 1_000.0)) / (1024.0 * 1024.0)
}

pub fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    process::exit(1);
}

fn required_var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| {
        fail(&format!(
            "{name} is missing. Put TWINSEAL_ALPHA and TWINSEAL_OMEGA in .env (see .env.example). Run: ./scripts/gen-keys.sh"
        ))
    })
}

fn parse_hex_key(name: &str, value: String) -> [u8; KEY_LENGTH] {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned.len() != KEY_LENGTH * 2 {
        fail(&format!(
            "{name} must be exactly {} hex characters (32 bytes)",
            KEY_LENGTH * 2
        ));
    }
    let mut out = [0u8; KEY_LENGTH];
    for (i, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(chunk)
            .unwrap_or_else(|_| fail(&format!("{name} is not valid hex")));
        out[i] = u8::from_str_radix(hex, 16)
            .unwrap_or_else(|_| fail(&format!("{name} is not valid hex")));
    }
    out
}
