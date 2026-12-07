# Third-party crates

Every crate in Cargo.lock other than sqan itself. Versions and licenses from
`cargo metadata --format-version 1 --locked` (2026-12-06).

| Crate | Version | License (SPDX, as declared) | Used under | Repository | Why |
|---|---|---|---|---|---|
| regex | 1.13.2 | MIT OR Apache-2.0 | MIT | https://github.com/rust-lang/regex | pattern matching (linear time) |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | MIT | https://github.com/rust-lang/regex | dependency of regex |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | MIT | https://github.com/rust-lang/regex | dependency of regex |
| aho-corasick | 1.1.5 | Unlicense OR MIT | MIT | https://github.com/BurntSushi/aho-corasick | dependency of regex (perf feature) |
| memchr | 2.8.4 | Unlicense OR MIT | MIT | https://github.com/BurntSushi/memchr | dependency of regex (perf feature) |
| libc | 0.2.191 | MIT OR Apache-2.0 | MIT | https://github.com/rust-lang/libc | unix only: O_NOFOLLOW / O_NONBLOCK constants (and mkfifo in tests) |

No other dependencies: SHA-256, JSON output, the baseline JSON reader, PEM/base64 decoding, the
thread pool and the IaC-mode parsers (HCL, YAML, JSON with line numbers, Bicep, Pulumi
TypeScript/Python argument reader, Helm template rendering; src/iac/) are written in this crate.
