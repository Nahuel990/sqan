// IaC mode tests: dev cases in tests/iac/cases must give exactly the (file, line, class) set in
// tests/iac/expected.jsonl (labels written by hand before comparing); malformed and mutated
// inputs must not crash; -fail / -no-evidence / formats behave as documented.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/iac/cases");
const EXPECTED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/iac/expected.jsonl");
const MALFORMED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/iac/malformed");

fn sqan(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sqan"))
        .args(args)
        .env("PATH", "/nonexistent")
        .output()
        .unwrap()
}

/// Pulls "key":"value" / "key":number out of one flat JSON line (test helper, no escapes needed).
fn field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":");
    let i = line.find(&pat)? + pat.len();
    let rest = &line[i..];
    if let Some(r) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut esc = false;
        for c in r.chars() {
            if esc {
                out.push(c);
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                return Some(out);
            } else {
                out.push(c);
            }
        }
        None
    } else {
        Some(
            rest.chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect(),
        )
    }
}

type Key = (String, u32, String);

fn keys(jsonl: &str) -> BTreeMap<Key, usize> {
    let mut m = BTreeMap::new();
    for l in jsonl.lines().filter(|l| !l.trim().is_empty()) {
        let k = (
            field(l, "file").unwrap(),
            field(l, "line").unwrap().parse().unwrap(),
            field(l, "class").unwrap(),
        );
        *m.entry(k).or_insert(0) += 1;
    }
    m
}

#[test]
fn dev_cases_match_expected_labels() {
    let out = sqan(&["iac", CASES, "-format", "jsonl"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let got = keys(&text);
    let want = keys(&fs::read_to_string(EXPECTED).unwrap());
    let missing: Vec<&Key> = want.keys().filter(|k| !got.contains_key(*k)).collect();
    let extra: Vec<&Key> = got.keys().filter(|k| !want.contains_key(*k)).collect();
    let dup: Vec<&Key> = got
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(k, _)| k)
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty() && dup.is_empty(),
        "missing {missing:?}\nextra {extra:?}\nduplicate {dup:?}"
    );
    // every finding carries the documented fields
    for l in text.lines() {
        for k in [
            "file",
            "line",
            "resource",
            "attribute",
            "value",
            "class",
            "algorithm",
            "kind",
            "reason",
            "source_url",
        ] {
            assert!(l.contains(&format!("\"{k}\":")), "{k} missing in {l}");
        }
        let kind = field(l, "kind").unwrap();
        assert!(
            ["direct", "variable", "default", "module", "override"].contains(&kind.as_str()),
            "{l}"
        );
        let alg = field(l, "algorithm").unwrap();
        assert!(
            ["RSA", "EC", "ED", "DH", "null"].contains(&alg.as_str()),
            "{l}"
        );
        assert!(
            field(l, "source_url").unwrap().starts_with("https://"),
            "{l}"
        );
    }
}

#[test]
fn fail_flag_only_on_qv_or_hybrid() {
    let out = sqan(&["iac", "-fail", CASES]);
    assert_eq!(out.status.code(), Some(3));
    let tmp = std::env::temp_dir().join(format!("sqan-iac-pq-{}", std::process::id()));
    fs::create_dir_all(&tmp).unwrap();
    fs::write(tmp.join("main.tf"), "resource \"aws_kms_key\" \"a\" {\n  customer_master_key_spec = \"ML_DSA_44\"\n}\nresource \"aws_kms_key\" \"b\" {}\nresource \"aws_api_gateway_domain_name\" \"c\" {}\n").unwrap();
    let out = sqan(&["iac", "-fail", "-format", "jsonl", tmp.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    fs::remove_dir_all(&tmp).unwrap();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert_eq!(text.lines().count(), 3, "{text}");
}

#[test]
fn no_evidence_and_formats() {
    let out = sqan(&["iac", "-no-evidence", "-format", "jsonl", CASES]);
    for l in String::from_utf8(out.stdout).unwrap().lines() {
        assert_eq!(field(l, "value").as_deref(), Some(""), "{l}");
    }
    for f in ["text", "sarif", "cbom"] {
        let out = sqan(&["iac", "-format", f, CASES]);
        assert_eq!(out.status.code(), Some(0));
        assert!(!out.stdout.is_empty());
    }
    let out = sqan(&["iac", "-format", "xml", CASES]);
    assert_eq!(out.status.code(), Some(2));
    let out = sqan(&["iac", "/nonexistent/dir"]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn malformed_inputs_do_not_crash() {
    let out = sqan(&["iac", "-format", "jsonl", MALFORMED]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("internal error"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn collect(dir: &Path, root: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    let mut es: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    es.sort();
    for p in es {
        if p.is_dir() {
            collect(&p, root, out);
        } else {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, fs::read(&p).unwrap()));
        }
    }
}

/// Cuts, duplicates and inserts bytes in the dev cases; every parser must return without panicking.
#[test]
fn mutated_dev_cases_never_panic() {
    let mut files = Vec::new();
    collect(Path::new(CASES), Path::new(CASES), &mut files);
    let dict: &[&[u8]] = &[
        b"{",
        b"}",
        b"[",
        b"]",
        b"(",
        b"\"",
        b"'",
        b"${",
        b"{{",
        b"}}",
        b"\n",
        b"  ",
        b"- ",
        b": ",
        b"!Ref ",
        b"<<EOT\n",
        b"*",
        b"&a ",
        b"#",
        b"/*",
        b"\xff",
        b"resource ",
        b"= ",
        b"'''",
        b"`",
    ];
    let mut r = Rng(0x9e3779b97f4a7c15);
    for round in 0..1000 {
        let mut set = Vec::new();
        for (rel, data) in &files {
            let mut d = data.clone();
            for _ in 0..1 + r.below(6) {
                let pos = r.below(d.len() + 1);
                match r.below(4) {
                    0 => d.truncate(pos),
                    1 => {
                        let w = dict[r.below(dict.len())];
                        d.splice(pos..pos, w.iter().copied());
                    }
                    2 => {
                        let end = (pos + r.below(40)).min(d.len());
                        d.drain(pos..end);
                    }
                    _ => {
                        let end = (pos + r.below(200)).min(d.len());
                        let chunk = d[pos..end].to_vec();
                        d.splice(pos..pos, chunk.into_iter().cycle().take(r.below(2000)));
                    }
                }
            }
            set.push((rel.clone(), d));
        }
        for one in &set {
            let single = vec![one.clone()];
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let ok = std::panic::catch_unwind(|| {
                    sqan::iac::scan_files_opt(&single, &|_| None, false)
                })
                .is_ok();
                let _ = tx.send(ok);
            });
            match rx.recv_timeout(std::time::Duration::from_secs(5)) {
                Ok(ok) => assert!(ok, "panic in round {round} on {}", one.0),
                Err(_) => {
                    let dump = std::env::temp_dir().join("sqan-iac-hang.bin");
                    fs::write(&dump, &one.1).unwrap();
                    panic!(
                        "round {round}: {} did not finish in 5 s (input saved to {})",
                        one.0,
                        dump.display()
                    );
                }
            }
        }
        let res = std::panic::catch_unwind(|| sqan::iac::scan_files_opt(&set, &|_| None, false));
        assert!(res.is_ok(), "panic in round {round}");
    }
    // pathological nesting
    let deep: Vec<(String, Vec<u8>)> = vec![
        (
            "a.tf".into(),
            format!("x = {}", "[".repeat(20000)).into_bytes(),
        ),
        ("a.yaml".into(), "[".repeat(20000).into_bytes()),
        (
            "b.yaml".into(),
            (0..2000)
                .map(|i| format!("{}k:\n", " ".repeat(i)))
                .collect::<String>()
                .into_bytes(),
        ),
        (
            "a.json".into(),
            format!("{{\"resources\": {}", "[".repeat(20000)).into_bytes(),
        ),
        (
            "a.bicep".into(),
            format!("var x = {}", "{a: ".repeat(20000)).into_bytes(),
        ),
        (
            "a.ts".into(),
            format!(
                "import * as aws from \"@pulumi/aws\"\nnew aws.kms.Key(\"k\", {})",
                "{a: ".repeat(20000)
            )
            .into_bytes(),
        ),
    ];
    let res = std::panic::catch_unwind(|| sqan::iac::scan_files_opt(&deep, &|_| None, false));
    assert!(res.is_ok());
}

#[test]
fn iac_baseline_suppresses_known_and_survives_line_shifts() {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("qv_iac_bl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let tf = "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n";
    std::fs::write(dir.join("main.tf"), tf).unwrap();
    let bl = dir.join("bl.jsonl");
    let bin = env!("CARGO_BIN_EXE_sqan");
    let w = Command::new(bin)
        .args(["iac", "-write-baseline"])
        .arg(&bl)
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(w.status.code(), Some(0));
    // shift lines: the same finding must still be recognized
    std::fs::write(dir.join("main.tf"), format!("\n\n# comment\n{tf}")).unwrap();
    let r = Command::new(bin)
        .args(["iac", "-fail", "-format", "jsonl", "-baseline"])
        .arg(&bl)
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(
        r.status.code(),
        Some(0),
        "known finding should not fail: {}",
        String::from_utf8_lossy(&r.stdout)
    );
    // a new finding must fail
    std::fs::write(
        dir.join("new.tf"),
        "resource \"aws_kms_key\" \"n\" {\n  customer_master_key_spec = \"ECC_NIST_P256\"\n}\n",
    )
    .unwrap();
    let r2 = Command::new(bin)
        .args(["iac", "-fail", "-format", "jsonl", "-baseline"])
        .arg(&bl)
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&r2.stdout).contains("new.tf"));
    let _ = std::fs::remove_dir_all(&dir);
}
