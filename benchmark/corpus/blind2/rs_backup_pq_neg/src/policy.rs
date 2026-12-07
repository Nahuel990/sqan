/// Algorithms that must never appear in a backup header. Checked on restore.
pub const BANNED_HEADER_ALGS: &[&str] = &["rsa-oaep", "ecdh-p256", "x25519"];

pub fn header_allowed(alg: &str) -> bool {
    !BANNED_HEADER_ALGS.contains(&alg.to_ascii_lowercase().as_str())
}
