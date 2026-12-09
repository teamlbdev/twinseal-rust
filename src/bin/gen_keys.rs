use twinseal::generate_key;

fn main() {
    let key_a = generate_key();
    let key_b = generate_key();
    println!("# Twin Seal keys. Copy these into .env and keep .env private.");
    println!("TWINSEAL_ALPHA={}", hex(&key_a));
    println!("TWINSEAL_OMEGA={}", hex(&key_b));
    println!("TWINSEAL_CONTEXT=notes");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
