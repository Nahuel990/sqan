//! Port of Go 1.25 encoding/pem.Decode (with encoding/base64 StdEncoding, non-strict) and the
//! scanner's PEM block classification.

use crate::gostr::{find, rfind, trim_right_set, trim_space};

pub struct Block {
    pub typ: Vec<u8>,
    pub bytes: Vec<u8>,
}

fn get_line(data: &[u8]) -> (&[u8], &[u8], isize) {
    let (mut i, j) = match data.iter().position(|&c| c == b'\n') {
        None => (data.len(), data.len()),
        Some(i) => (i, i + 1),
    };
    if j != i && i > 0 && data[i - 1] == b'\r' {
        i -= 1;
    }
    (trim_right_set(&data[..i], b" \t"), &data[j..], j as isize)
}

fn at(s: &[u8], i: isize) -> &[u8] {
    // Go slicing s[i:]; a negative or too large index panics in Go and here.
    &s[usize::try_from(i).expect("slice bounds out of range")..]
}

/// encoding/pem.Decode
pub fn decode(data: &[u8]) -> (Option<Block>, &[u8]) {
    const PEM_END: &[u8] = b"\n-----END ";
    const BEGIN: &[u8] = b"-----BEGIN ";
    let mut rest = data;
    let mut end_trailer_index: isize = 0;
    loop {
        if end_trailer_index < 0 || end_trailer_index as usize > rest.len() {
            return (None, data);
        }
        rest = &rest[end_trailer_index as usize..];
        let mut end_index = match find(rest, PEM_END) {
            None => return (None, data),
            Some(i) => i as isize,
        };
        end_trailer_index = end_index + PEM_END.len() as isize;
        let begin_index = match rfind(&rest[..end_index as usize], BEGIN) {
            None => continue,
            Some(b) => b,
        };
        if begin_index > 0 && rest[begin_index - 1] != b'\n' {
            continue;
        }
        let skip = (begin_index + BEGIN.len()) as isize;
        rest = &rest[skip as usize..];
        end_index -= skip;
        end_trailer_index -= skip;

        let (type_line, r, consumed) = get_line(rest);
        rest = r;
        end_index -= consumed;
        end_trailer_index -= consumed;
        if !type_line.ends_with(b"-----") {
            continue;
        }
        let type_line = &type_line[..type_line.len() - 5];

        let mut headers: Vec<Vec<u8>> = Vec::new();
        loop {
            if rest.is_empty() {
                return (None, data);
            }
            let (line, next, consumed) = get_line(rest);
            let c = match line.iter().position(|&c| c == b':') {
                None => break,
                Some(c) => c,
            };
            let key = trim_space(&line[..c]).to_vec();
            if !headers.contains(&key) {
                headers.push(key);
            }
            rest = next;
            end_index -= consumed;
            end_trailer_index -= consumed;
        }

        if !headers.is_empty() && end_index < 0 {
            continue;
        }

        let end_trailer = at(rest, end_trailer_index);
        let end_trailer_len = type_line.len() + 5;
        if end_trailer.len() < end_trailer_len {
            continue;
        }
        let rest_of_end_line = &end_trailer[end_trailer_len..];
        let et = &end_trailer[..end_trailer_len];
        if !et.starts_with(type_line) || !et.ends_with(b"-----") {
            continue;
        }
        if !get_line(rest_of_end_line).0.is_empty() {
            continue;
        }

        let mut bytes = Vec::new();
        if end_index > 0 {
            let b64: Vec<u8> = rest[..end_index as usize]
                .iter()
                .copied()
                .filter(|&c| c != b' ' && c != b'\t')
                .collect();
            match b64_decode(&b64) {
                Some(b) => bytes = b,
                None => continue,
            }
        }
        let (_, r, _) = get_line(at(rest, end_index + PEM_END.len() as isize - 1));
        return (
            Some(Block {
                typ: type_line.to_vec(),
                bytes,
            }),
            r,
        );
    }
}

fn b64_val(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    } as u32)
}

/// base64.StdEncoding.Decode: '\r' and '\n' are ignored, padding is required, the unused bits of
/// the last quantum are not checked (non-strict). Returns None on any CorruptInputError.
pub fn b64_decode(src: &[u8]) -> Option<Vec<u8>> {
    let s: Vec<u8> = src
        .iter()
        .copied()
        .filter(|&c| c != b'\r' && c != b'\n')
        .collect();
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let n = s.len() / 4;
    for (qi, q) in s.chunks(4).enumerate() {
        let last = qi + 1 == n;
        let pads = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pads > 0 && !last {
            return None;
        }
        if pads > 2 {
            return None;
        }
        let mut v = 0u32;
        for &c in &q[..4 - pads] {
            v = (v << 6) | b64_val(c)?;
        }
        v <<= 6 * pads as u32;
        let bytes = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
        out.extend_from_slice(&bytes[..3 - pads]);
    }
    Some(out)
}

/// The scanner's pemFamily. Go parses CERTIFICATE / PUBLIC KEY / PRIVATE KEY / CERTIFICATE
/// REQUEST with crypto/x509 and falls back to an OID byte scan on parse errors; this port uses
/// the OID scan for all four (known divergence: DSA keys and unknown key
/// algorithms that Go's x509 parses without error).
pub fn pem_family(b: &Block) -> &'static str {
    match &b.typ[..] {
        b"RSA PRIVATE KEY" | b"RSA PUBLIC KEY" => "RSA",
        b"EC PRIVATE KEY" | b"EC PARAMETERS" => "EC",
        b"DSA PRIVATE KEY" => "DSA",
        b"DH PARAMETERS" | b"X9.42 DH PARAMETERS" => "DH",
        b"OPENSSH PRIVATE KEY" => {
            let s = &b.bytes;
            if find(s, b"ssh-ed25519").is_some() {
                "ED"
            } else if find(s, b"ssh-rsa").is_some() {
                "RSA"
            } else if find(s, b"ecdsa-sha2").is_some() {
                "EC"
            } else if find(s, b"ssh-dss").is_some() {
                "DSA"
            } else {
                ""
            }
        }
        b"CERTIFICATE" | b"PUBLIC KEY" | b"PRIVATE KEY" | b"CERTIFICATE REQUEST" => {
            oid_family(&b.bytes)
        }
        _ => "",
    }
}

/// oidFamily: look for the algorithm OID bytes.
pub fn oid_family(der: &[u8]) -> &'static str {
    const OIDS: &[(&[u8], &str)] = &[
        (b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", "RSA"),
        (b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a", "RSA"),
        (b"\x2a\x86\x48\xce\x3d\x02\x01", "EC"),
        (b"\x2a\x86\x48\xce\x38\x04\x01", "DSA"),
        (b"\x2b\x65\x70", "ED"),
        (b"\x2b\x65\x71", "ED"),
        (b"\x2b\x65\x6e", "ED"),
        (b"\x2b\x65\x6f", "ED"),
        (b"\x2a\x86\x48\x86\xf7\x0d\x01\x03\x01", "DH"),
        (b"\x2a\x86\x48\xce\x3e\x02\x01", "DH"),
    ];
    for (oid, fam) in OIDS {
        if find(der, oid).is_some() {
            return fam;
        }
    }
    ""
}
