//! Timing for 100 short texts and 100 long texts.

use std::time::Instant;

use twinseal::{decrypt_text, encrypt_text, generate_key};

const SHORT_COUNT: usize = 100;
const LONG_COUNT: usize = 100;
const SHORT_CHARS: usize = 64;
const LONG_CHARS: usize = 100_000;

fn build_text(kind: &str, index: usize, length: usize) -> String {
    let prefix = format!("{kind}-{index:03}:");
    let body = "abcdefghijklmnopqrstuvwxyz ";
    let repeats = (length / body.len()) + 2;
    let raw = format!("{prefix}{}", body.repeat(repeats));
    raw.chars().take(length).collect()
}

fn time_batch(texts: &[String], key_a: &[u8], key_b: &[u8], context: &str) -> (f64, f64) {
    encrypt_text(&texts[0], key_a, key_b, context).unwrap();

    let started = Instant::now();
    let blobs: Vec<Vec<u8>> = texts
        .iter()
        .map(|text| encrypt_text(text, key_a, key_b, context).unwrap())
        .collect();
    let encrypt_seconds = started.elapsed().as_secs_f64();

    decrypt_text(&blobs[0], key_a, key_b, context).unwrap();
    let started = Instant::now();
    let opened: Vec<String> = blobs
        .iter()
        .map(|blob| decrypt_text(blob, key_a, key_b, context).unwrap())
        .collect();
    let decrypt_seconds = started.elapsed().as_secs_f64();

    assert_eq!(opened, texts);
    (encrypt_seconds, decrypt_seconds)
}

fn line(cells: &[&str]) -> String {
    format!("| {} |", cells.join(" | "))
}

#[test]
fn short_and_long_text_performance() {
    let key_a = generate_key();
    let key_b = generate_key();
    let context = "perf";
    let short_texts: Vec<String> = (0..SHORT_COUNT)
        .map(|index| build_text("short", index, SHORT_CHARS))
        .collect();
    let long_texts: Vec<String> = (0..LONG_COUNT)
        .map(|index| build_text("long", index, LONG_CHARS))
        .collect();

    let (short_encrypt, short_decrypt) = time_batch(&short_texts, &key_a, &key_b, context);
    let (long_encrypt, long_decrypt) = time_batch(&long_texts, &key_a, &key_b, context);

    let header = [
        "Set",
        "Texts",
        "Chars each",
        "Total bytes",
        "Encrypt ms",
        "Decrypt ms",
        "Encrypt us/text",
        "Decrypt us/text",
        "Encrypt MiB/s",
        "Decrypt MiB/s",
    ];
    let mut table = vec![line(&header), line(&["---"; 10])];
    for (name, count, chars, encrypt_seconds, decrypt_seconds) in [
        (
            "short",
            SHORT_COUNT,
            SHORT_CHARS,
            short_encrypt,
            short_decrypt,
        ),
        ("long", LONG_COUNT, LONG_CHARS, long_encrypt, long_decrypt),
    ] {
        let total_bytes = (count * chars) as f64;
        table.push(line(&[
            name,
            &count.to_string(),
            &chars.to_string(),
            &((count * chars).to_string()),
            &format!("{:.3}", encrypt_seconds * 1_000.0),
            &format!("{:.3}", decrypt_seconds * 1_000.0),
            &format!("{:.1}", encrypt_seconds * 1_000_000.0 / count as f64),
            &format!("{:.1}", decrypt_seconds * 1_000_000.0 / count as f64),
            &format!("{:.2}", (total_bytes / encrypt_seconds) / (1024.0 * 1024.0)),
            &format!("{:.2}", (total_bytes / decrypt_seconds) / (1024.0 * 1024.0)),
        ]));
    }
    println!("{}", table.join("\n"));
    assert!(short_encrypt > 0.0);
    assert!(short_decrypt > 0.0);
    assert!(long_encrypt > 0.0);
    assert!(long_decrypt > 0.0);
}
