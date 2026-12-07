use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;

#[derive(Deserialize)]
struct File {
    tls: TlsSection,
}

#[derive(Deserialize)]
struct TlsSection {
    server_name: String,
    kx_groups: Vec<String>,
}

fn group_by_name(name: &str) -> &'static dyn SupportedKxGroup {
    match name {
        "x25519" => kx_group::X25519,
        "secp256r1" => kx_group::SECP256R1,
        "secp384r1" => kx_group::SECP384R1,
        other => panic!("unsupported key exchange group: {other}"),
    }
}

fn main() {
    let raw = std::fs::read_to_string("config/tls.toml").expect("missing config/tls.toml");
    let file: File = toml::from_str(&raw).expect("invalid tls.toml");

    let provider = CryptoProvider {
        kx_groups: file.tls.kx_groups.iter().map(|g| group_by_name(g)).collect(),
        ..default_provider()
    };
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("bad protocol versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    println!("client for {} ready, {} groups", file.tls.server_name, config.crypto_provider().kx_groups.len());
}
