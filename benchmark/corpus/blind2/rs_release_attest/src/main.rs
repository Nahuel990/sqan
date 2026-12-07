mod signing;

use std::env;
use std::fs;

fn main() {
    let path = env::args().nth(1).expect("usage: release-attest <file>");
    let data = fs::read(&path).expect("read artifact");
    let attestor = signing::Attestor::generate();
    let sig = attestor.attest(&data);
    println!("pub {}", hex::encode(attestor.verifying_key().to_bytes()));
    println!("sig {}", hex::encode(sig.to_bytes()));
}
