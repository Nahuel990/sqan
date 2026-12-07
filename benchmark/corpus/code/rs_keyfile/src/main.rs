use std::fs;

const CLIENT_KEY: &str = "keys/client_ed25519.pem";
const CA_CERT: &str = "keys/ca_rsa.crt";

fn main() {
    let key = fs::read(CLIENT_KEY).expect("client key missing");
    let ca = fs::read(CA_CERT).expect("CA certificate missing");
    println!("loaded {} key bytes and {} CA bytes", key.len(), ca.len());
}
