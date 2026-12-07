// Port of the Go safety_test.go: symlink escape, FIFO hang, secret leak, control characters,
// huge line + file limit, and a parser robustness test (deterministic random inputs in place
// of Go's native fuzzing).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "sqan-test-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst),
            nanos
        ));
        fs::create_dir(&p).unwrap();
        TempDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, args: &[&str]) -> (String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sqan"));
    cmd.args(args)
        .arg(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("scanner hung");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    child.stderr.take().unwrap().read_to_end(&mut err).unwrap();
    (
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[cfg(unix)]
#[test]
fn symlinks_not_followed() {
    use std::os::unix::fs::symlink;
    let outside = TempDir::new();
    fs::write(outside.path().join("secret.py"), "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)  # OUTSIDE-SECRET\n").unwrap();
    fs::create_dir_all(outside.path().join("d")).unwrap();
    fs::write(
        outside.path().join("d").join("x.py"),
        "k = rsa.generate_private_key(65537, 2048)\n",
    )
    .unwrap();
    let repo = TempDir::new();
    symlink(
        outside.path().join("secret.py"),
        repo.path().join("link.py"),
    )
    .unwrap();
    symlink(outside.path().join("d"), repo.path().join("linkdir")).unwrap();
    symlink("/etc/passwd", repo.path().join("passwd.pem")).unwrap();
    let (out, _) = run(repo.path(), &[]);
    if out.contains("OUTSIDE") || out.contains("link") || out.contains("root:") {
        panic!("followed a symlink: {out}");
    }
}

#[cfg(unix)]
#[test]
fn fifo_does_not_hang() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let repo = TempDir::new();
    let fifo = CString::new(repo.path().join("pipe.pem").as_os_str().as_bytes()).unwrap();
    if unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } != 0 {
        eprintln!("mkfifo not available; skipped");
        return;
    }
    fs::write(
        repo.path().join("a.go"),
        "package a\nimport \"crypto/rsa\"\nvar _, _ = rsa.GenerateKey(nil, 2048)\n",
    )
    .unwrap();
    let (out, _) = run(repo.path(), &[]);
    assert!(
        out.contains("a.go"),
        "expected finding in a.go, got {out:?}"
    );
}

#[test]
fn secrets_redacted() {
    let repo = TempDir::new();
    let src = "import jwt\nDB_PASSWORD = \"hunter2-very-secret\"\ntok = jwt.encode(c, \"sk_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\", algorithm=\"RS256\", api_key=\"AKIAXXXXXXXXXXXXXXXX\")\n";
    fs::write(repo.path().join("app.py"), src).unwrap();
    let (out, _) = run(repo.path(), &[]);
    assert!(out.contains("RSA"), "expected RS256 finding, got {out:?}");
    for s in [
        "sk_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "AKIAXXXXXXXXXXXXXXXX",
        "hunter2",
    ] {
        assert!(!out.contains(s), "secret {s:?} leaked: {out}");
    }
    // The Go test parses the first line of the default (text) output as JSON, which can never
    // carry evidence; here the JSONL output is checked so the assertion has teeth.
    let (out2, _) = run(repo.path(), &["-no-evidence", "-format", "jsonl"]);
    let first = out2.lines().next().unwrap_or("");
    assert!(
        first.contains("\"evidence\":\"\""),
        "-no-evidence still printed evidence: {first}"
    );
}

#[cfg(unix)]
#[test]
fn control_chars_stripped() {
    let repo = TempDir::new();
    let name = "evil\x1b[31m.py";
    if fs::write(
        repo.path().join(name),
        "k = rsa.generate_private_key(65537, 2048) \x1b]0;pwned\x07\n",
    )
    .is_err()
    {
        eprintln!("filesystem rejects the name; skipped");
        return;
    }
    let (out, _) = run(repo.path(), &[]);
    assert!(
        !out.contains('\x1b') && !out.contains('\x07'),
        "control characters in output: {out:?}"
    );
}

#[test]
fn huge_line_and_many_files() {
    let repo = TempDir::new();
    fs::write(
        repo.path().join("min.js"),
        "a('x')+".repeat(300000) + "crypto.createECDH('prime256v1')",
    )
    .unwrap();
    for i in 0..50u8 {
        let name = format!("f{}{}.py", (b'a' + i % 26) as char, (b'a' + i / 26) as char);
        fs::write(repo.path().join(name), "x = 1\n").unwrap();
    }
    let start = Instant::now();
    let (_, errs) = run(repo.path(), &["-max-files", "10"]);
    assert!(errs.contains("partial"), "limit not reported: {errs:?}");
    assert!(
        start.elapsed() <= Duration::from_secs(10),
        "too slow on huge line"
    );
}

// ---- parsers that see untrusted bytes must never panic ----

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutate(r: &mut Rng, seed: &[u8], dict: &[&[u8]]) -> Vec<u8> {
    let mut d = seed.to_vec();
    for _ in 0..1 + r.below(8) {
        match r.below(6) {
            0 if !d.is_empty() => {
                let i = r.below(d.len());
                d[i] = r.next() as u8;
            }
            1 => {
                let i = r.below(d.len() + 1);
                d.insert(i, r.next() as u8);
            }
            2 if !d.is_empty() => {
                let i = r.below(d.len());
                d.remove(i);
            }
            3 => {
                let w = dict[r.below(dict.len())];
                let i = r.below(d.len() + 1);
                d.splice(i..i, w.iter().copied());
            }
            4 if !d.is_empty() => {
                let a = r.below(d.len());
                let b = a + r.below(d.len() - a);
                let piece = d[a..=b.min(d.len() - 1)].to_vec();
                let i = r.below(d.len() + 1);
                d.splice(i..i, piece);
            }
            _ => d.truncate(r.below(d.len() + 1)),
        }
    }
    d
}

#[test]
fn parsers_never_panic() {
    use sqan::scan::*;
    let seeds: Vec<(&[u8], &str)> = vec![
        (
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "py",
        ),
        (b"/* a \" ' ` */ x = \"RSA\" # c\n\"\"\"doc", "c"),
        (
            b"ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA;",
            "cfg",
        ),
    ];
    let dict: Vec<&[u8]> = vec![
        b"-----BEGIN ",
        b"-----END ",
        b"-----",
        b"\n",
        b"\r\n",
        b"\"\"\"",
        b"'''",
        b"/*",
        b"*/",
        b"//",
        b"#",
        b"\\",
        b"\"",
        b"'",
        b"`",
        b":",
        b"=",
        b"RSA",
        b"ES256",
        b"def _f(",
        b"function f(",
        b"func f(",
        b"fn f(",
        b"{",
        b"}",
        b"\xff",
        b"\xc5\xbf",
        b"\xe2\x80\xa8",
        b"Proc-Type: x\n",
        b"rsa.generate_private_key(",
        b"ssh-rsa AAAA",
        b"KEY",
        b"openssl genpkey -algorithm EC",
        b"- x25519",
    ];
    let langs = [
        "py", "js", "go", "java", "c", "rs", "cs", "php", "rb", "swift", "cfg", "sh", "key", "",
        "x",
    ];
    let mut r = Rng(0x9E3779B97F4A7C15);
    let iters: usize = std::env::var("SQAN_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20000);
    for it in 0..iters {
        let (seed, lang0) = seeds[it % seeds.len()];
        let data = mutate(&mut r, seed, &dict);
        let lang: &'static str = if r.below(3) == 0 {
            langs[r.below(langs.len())]
        } else {
            lang0
        };
        let lines: Vec<Vec<u8>> = data.split(|&c| c == b'\n').map(|l| l.to_vec()).collect();
        let mut fd = FileData::new(b"x".to_vec(), PathBuf::from("x"));
        fd.lang = lang;
        fd.code = strip_comments(&lines, lang);
        fd.lines = Some(lines);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        scan_keys(&fd, &mut out, &mut seen, false);
        let consts: HashMap<Vec<u8>, Vec<u8>> = HashMap::from([(b"A".to_vec(), data.clone())]);
        scan_config(&fd, &mut out, &mut seen, &consts, false);
        if [
            "py", "c", "js", "go", "java", "rs", "cs", "php", "rb", "swift",
        ]
        .contains(&lang)
        {
            let files = std::slice::from_ref(&fd);
            let ctx = Ctx {
                files,
                consts: HashMap::from([(
                    Vec::new(),
                    HashMap::from([(b"KEY".to_vec(), data.clone())]),
                )]),
                proj_text: HashMap::from([(Vec::new(), Vec::new())]),
                proj_files: HashMap::new(),
                pf_cache: Mutex::new(HashMap::new()),
                wc_cache: Mutex::new(HashMap::new()),
                omit_evidence: false,
            };
            ctx.scan_file(&fd);
            wrapper_pass(&ctx, &out);
        }
        classify_list(&data, true);
        cipher_fams(&data);
        redact(&data);
        sqan::json::baseline_fingerprint(&data);
        sqan::pem::decode(&data);
    }
}

#[test]
fn missing_dir_is_an_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_sqan"))
        .arg("/nonexistent/sqan-dir")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn unknown_format_is_an_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_sqan"))
        .args(["-format", "xml", "."])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
