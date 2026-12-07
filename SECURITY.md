# sqan security model

sqan reads repositories it does not trust (CI on pull requests, third-party code). Guarantees:

- Never executes, builds, or installs anything from the scanned tree. Read-only.
- No network access. Dependencies: the `regex` crate family and `libc` (unix only), listed in THIRD_PARTY.md.
- Regex engine: Rust `regex` (finite automata, no backtracking): matching time is linear in input size.
- Symlinks are never followed: the walk reads only regular files; each open uses O_NOFOLLOW and the resolved path must be inside the scan root. Devices, sockets and FIFOs are skipped (O_NONBLOCK as a second guard). On Windows (no O_NOFOLLOW), the regular-file walk, the root check and a post-open regular-file check apply.
- Limits: files > 2 MiB skipped; lines cut at 8 KiB for matching; `-max-files` and `-max-bytes`; a partial scan is reported on stderr.
- Output: evidence is redacted (values assigned to password/secret/token/api_key/private_key-like names, and 32+ character base64/hex blobs) and capped at 120 characters; control characters are stripped from paths and evidence. `-no-evidence` omits the source line.
- One malformed file cannot stop the scan: per-file panic recovery.
- Parsers for IaC formats (HCL, YAML, JSON, Bicep) have bounded recursion and size limits.

Tests: `tests/safety.rs` (symlink escape, FIFO hang, secret leak, control characters, huge line, file limit), a seeded random-input test over the parsers (1M inputs, no panic), and malformed-input tests for the IaC parsers.
Builds: toolchain pinned in rust-toolchain.toml, dependencies in Cargo.lock, local paths stripped. Three local builds on one Mac gave the same SHA-256. A local rebuild of the v0.3.0 macOS ARM release did NOT match the release hash (local compiler: Homebrew Rust 1.100.1 with Homebrew LLVM; CI: official Rust 1.100.1). Cross-machine reproducibility is not verified.
Not yet done: signed releases, SLSA provenance, an independent security review.

Report a vulnerability: open a private security advisory on this repository.
