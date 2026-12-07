//! Minimal JSON output matching Go's encoding/json (HTML-safe escaping, MarshalIndent layout),
//! and a reader for baseline lines that follows json.Unmarshal into the Finding struct.

use crate::gostr::{decode_rune, RUNE_ERROR};

pub enum J {
    Str(Vec<u8>),
    Int(i64),
    Null,
    Arr(Vec<J>),
    Obj(Vec<(&'static str, J)>),
}

/// encoding/json appendString with escapeHTML = true
pub fn write_str(out: &mut Vec<u8>, s: &[u8]) {
    const HEX: &[u8] = b"0123456789abcdef";
    out.push(b'"');
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            match b {
                b'\\' | b'"' => {
                    out.push(b'\\');
                    out.push(b);
                }
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                b'<' | b'>' | b'&' | 0x00..=0x1f => {
                    out.extend_from_slice(b"\\u00");
                    out.push(HEX[(b >> 4) as usize]);
                    out.push(HEX[(b & 0xF) as usize]);
                }
                _ => out.push(b),
            }
            i += 1;
            continue;
        }
        let (c, size) = decode_rune(&s[i..]);
        if c == RUNE_ERROR && size == 1 {
            out.extend_from_slice(b"\\ufffd");
        } else if c == 0x2028 || c == 0x2029 {
            out.extend_from_slice(b"\\u202");
            out.push(HEX[(c & 0xF) as usize]);
        } else {
            out.extend_from_slice(&s[i..i + size]);
        }
        i += size;
    }
    out.push(b'"');
}

/// json.MarshalIndent(v, "", " ")
pub fn write_indent(out: &mut Vec<u8>, v: &J, depth: usize) {
    let nl = |out: &mut Vec<u8>, d: usize| {
        out.push(b'\n');
        for _ in 0..d {
            out.push(b' ');
        }
    };
    match v {
        J::Str(s) => write_str(out, s),
        J::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
        J::Null => out.extend_from_slice(b"null"),
        J::Arr(a) => {
            if a.is_empty() {
                out.extend_from_slice(b"[]");
                return;
            }
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                nl(out, depth + 1);
                write_indent(out, x, depth + 1);
            }
            nl(out, depth);
            out.push(b']');
        }
        J::Obj(o) => {
            if o.is_empty() {
                out.extend_from_slice(b"{}");
                return;
            }
            out.push(b'{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                nl(out, depth + 1);
                write_str(out, k.as_bytes());
                out.extend_from_slice(b": ");
                write_indent(out, x, depth + 1);
            }
            nl(out, depth);
            out.push(b'}');
        }
    }
}

// ---------- reader ----------

enum V {
    Str(Vec<u8>),
    Num(Vec<u8>),
    Bool,
    Null,
    Arr,
    Obj(Vec<(Vec<u8>, V)>),
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl P<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }
    fn lit(&mut self, w: &[u8]) -> Option<()> {
        if self.s[self.i..].starts_with(w) {
            self.i += w.len();
            Some(())
        } else {
            None
        }
    }
    fn value(&mut self) -> Option<V> {
        self.ws();
        let c = *self.s.get(self.i)?;
        match c {
            b'{' => {
                self.depth += 1;
                if self.depth > 10000 {
                    return None;
                }
                self.i += 1;
                let mut fields = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    self.depth -= 1;
                    return Some(V::Obj(fields));
                }
                loop {
                    self.ws();
                    if self.s.get(self.i) != Some(&b'"') {
                        return None;
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    let v = self.value()?;
                    fields.push((k, v));
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            self.depth -= 1;
                            return Some(V::Obj(fields));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.depth += 1;
                if self.depth > 10000 {
                    return None;
                }
                self.i += 1;
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    self.depth -= 1;
                    return Some(V::Arr);
                }
                loop {
                    self.value()?;
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            self.depth -= 1;
                            return Some(V::Arr);
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(V::Str),
            b't' => self.lit(b"true").map(|_| V::Bool),
            b'f' => self.lit(b"false").map(|_| V::Bool),
            b'n' => self.lit(b"null").map(|_| V::Null),
            b'-' | b'0'..=b'9' => self.number().map(V::Num),
            _ => None,
        }
    }
    fn digits(&mut self) -> usize {
        let st = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        self.i - st
    }
    fn number(&mut self) -> Option<Vec<u8>> {
        let st = self.i;
        if self.s[self.i] == b'-' {
            self.i += 1;
        }
        match self.s.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return None,
        }
        if self.s.get(self.i) == Some(&b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return None;
            }
        }
        if matches!(self.s.get(self.i), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        Some(self.s[st..self.i].to_vec())
    }
    fn hex4(&mut self) -> Option<u32> {
        let h = self.s.get(self.i..self.i + 4)?;
        let mut v = 0;
        for &c in h {
            v = v * 16 + (c as char).to_digit(16)?;
        }
        self.i += 4;
        Some(v)
    }
    /// string literal (validated as Go's scanner does) decoded as Go's unquote does
    fn string(&mut self) -> Option<Vec<u8>> {
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.i)?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut r = self.hex4()?;
                            if (0xD800..0xE000).contains(&r) {
                                // surrogate: valid pair or U+FFFD
                                let save = self.i;
                                let mut ok = false;
                                if r < 0xDC00 && self.s[self.i..].starts_with(b"\\u") {
                                    self.i += 2;
                                    {
                                        let r2 = self.hex4()?;
                                        if (0xDC00..0xE000).contains(&r2) {
                                            r = 0x10000 + ((r - 0xD800) << 10) + (r2 - 0xDC00);
                                            ok = true;
                                        }
                                    }
                                }
                                if !ok {
                                    self.i = save;
                                    r = RUNE_ERROR;
                                }
                            }
                            let ch = char::from_u32(r).unwrap_or('\u{FFFD}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return None,
                    }
                }
                0..=0x1f => return None,
                _ => {
                    let (r, w) = decode_rune(&self.s[self.i..]);
                    if r == RUNE_ERROR && w == 1 {
                        out.extend_from_slice("\u{FFFD}".as_bytes());
                    } else {
                        out.extend_from_slice(&self.s[self.i..self.i + w]);
                    }
                    self.i += w;
                }
            }
        }
    }
}

/// Go json field name folding (appendFoldedName): ASCII upper case; other runes map to the
/// smallest rune of their unicode.SimpleFold orbit. Only U+017F (-> 'S') and U+212A (-> 'K') fold
/// to ASCII; every other non-ASCII rune folds to a non-ASCII rune and cannot match a field name,
/// so it is kept as is.
fn fold(k: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < k.len() {
        let c = k[i];
        if c < 0x80 {
            out.push(c.to_ascii_uppercase());
            i += 1;
            continue;
        }
        let (r, w) = decode_rune(&k[i..]);
        match r {
            0x17F => out.push(b'S'),
            0x212A => out.push(b'K'),
            _ => out.extend_from_slice(&k[i..i + w]),
        }
        i += w;
    }
    out
}

/// json.Unmarshal(line, &Finding); returns the fingerprint when Unmarshal returns nil.
pub fn baseline_fingerprint(line: &[u8]) -> Option<Vec<u8>> {
    let mut p = P {
        s: line,
        i: 0,
        depth: 0,
    };
    let v = p.value()?;
    p.ws();
    if p.i != line.len() {
        return None;
    }
    let fields = match v {
        V::Null => return Some(Vec::new()),
        V::Obj(f) => f,
        _ => return None,
    };
    const NAMES: [&str; 6] = [
        "file",
        "line",
        "algorithm",
        "kind",
        "evidence",
        "fingerprint",
    ];
    let mut fp = Vec::new();
    let mut err = false;
    for (k, v) in fields {
        let name = NAMES.iter().find(|n| n.as_bytes() == &k[..]).or_else(|| {
            let fk = fold(&k);
            NAMES
                .iter()
                .find(|n| n.to_ascii_uppercase().as_bytes() == &fk[..])
        });
        let Some(name) = name else { continue };
        match (*name, v) {
            (_, V::Null) => {}
            ("line", V::Num(n)) => {
                if std::str::from_utf8(&n)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                    .is_none()
                {
                    err = true;
                }
            }
            ("line", _) => err = true,
            ("fingerprint", V::Str(s)) => fp = s,
            (_, V::Str(_)) => {}
            _ => err = true,
        }
    }
    if err {
        None
    } else {
        Some(fp)
    }
}
