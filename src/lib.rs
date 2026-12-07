//! sqan: finds quantum-vulnerable cryptography (RSA, DSA, DH, ECDH/ECDSA, EdDSA/X25519) in source code,
//! config files, scripts and key/cert files.
// The line scanners walk neighbouring lines by index (i-1, i+1, ...); index loops are clearer there.
#![allow(clippy::needless_range_loop)]

pub mod aws_policies;
pub mod cli;
pub mod fsx;
pub mod gostr;
pub mod iac;
pub mod json;
pub mod pem;
pub mod rx;
pub mod scan;
pub mod sha256;
