//! Byte-string helpers that reproduce the Go standard library behaviour the scanner relies on
//! (Go strings are byte sequences; invalid UTF-8 decodes as U+FFFD with width 1).

pub const RUNE_ERROR: u32 = 0xFFFD;

/// utf8.DecodeRune
pub fn decode_rune(s: &[u8]) -> (u32, usize) {
    let n = s.len();
    if n == 0 {
        return (RUNE_ERROR, 0);
    }
    let b0 = s[0];
    if b0 < 0x80 {
        return (b0 as u32, 1);
    }
    let (need, lo, hi, init) = match b0 {
        0xC2..=0xDF => (1, 0x80, 0xBF, (b0 & 0x1F) as u32),
        0xE0 => (2, 0xA0, 0xBF, (b0 & 0x0F) as u32),
        0xE1..=0xEC | 0xEE..=0xEF => (2, 0x80, 0xBF, (b0 & 0x0F) as u32),
        0xED => (2, 0x80, 0x9F, (b0 & 0x0F) as u32),
        0xF0 => (3, 0x90, 0xBF, (b0 & 0x07) as u32),
        0xF1..=0xF3 => (3, 0x80, 0xBF, (b0 & 0x07) as u32),
        0xF4 => (3, 0x80, 0x8F, (b0 & 0x07) as u32),
        _ => return (RUNE_ERROR, 1),
    };
    if n < need + 1 {
        return (RUNE_ERROR, 1);
    }
    let b1 = s[1];
    if b1 < lo || b1 > hi {
        return (RUNE_ERROR, 1);
    }
    let mut r = (init << 6) | (b1 & 0x3F) as u32;
    for &b in &s[2..=need] {
        if !(0x80..=0xBF).contains(&b) {
            return (RUNE_ERROR, 1);
        }
        r = (r << 6) | (b & 0x3F) as u32;
    }
    (r, need + 1)
}

/// utf8.DecodeLastRune
pub fn decode_last_rune(p: &[u8]) -> (u32, usize) {
    let end = p.len();
    if end == 0 {
        return (RUNE_ERROR, 0);
    }
    let mut start = end as isize - 1;
    let r = p[start as usize];
    if r < 0x80 {
        return (r as u32, 1);
    }
    let lim = (end as isize - 4).max(0);
    start -= 1;
    while start >= lim {
        if p[start as usize] & 0xC0 != 0x80 {
            break;
        }
        start -= 1;
    }
    if start < 0 {
        start = 0;
    }
    let start = start as usize;
    let (r, size) = decode_rune(&p[start..end]);
    if start + size != end {
        return (RUNE_ERROR, 1);
    }
    (r, size)
}

/// unicode.IsSpace
pub fn is_space(r: u32) -> bool {
    matches!(r, 0x09..=0x0D | 0x20 | 0x85 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000)
}

/// strings.TrimSpace
pub fn trim_space(s: &[u8]) -> &[u8] {
    let mut a = 0;
    while a < s.len() {
        let (r, w) = decode_rune(&s[a..]);
        if !is_space(r) {
            break;
        }
        a += w;
    }
    let mut b = s.len();
    while b > a {
        let (r, w) = decode_last_rune(&s[a..b]);
        if !is_space(r) {
            break;
        }
        b -= w;
    }
    &s[a..b]
}

/// strings.Fields
pub fn fields(s: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut start: Option<usize> = None;
    while i < s.len() {
        let (r, w) = decode_rune(&s[i..]);
        if is_space(r) {
            if let Some(st) = start.take() {
                out.push(&s[st..i]);
            }
        } else if start.is_none() {
            start = Some(i);
        }
        i += w;
    }
    if let Some(st) = start {
        out.push(&s[st..]);
    }
    out
}

/// strings.Trim with an ASCII cutset
pub fn trim_set<'a>(s: &'a [u8], set: &[u8]) -> &'a [u8] {
    let mut a = 0;
    let mut b = s.len();
    while a < b && set.contains(&s[a]) {
        a += 1;
    }
    while b > a && set.contains(&s[b - 1]) {
        b -= 1;
    }
    &s[a..b]
}

/// strings.TrimLeft with an ASCII cutset
pub fn trim_left_set<'a>(s: &'a [u8], set: &[u8]) -> &'a [u8] {
    let mut a = 0;
    while a < s.len() && set.contains(&s[a]) {
        a += 1;
    }
    &s[a..]
}

/// strings.TrimRight with an ASCII cutset
pub fn trim_right_set<'a>(s: &'a [u8], set: &[u8]) -> &'a [u8] {
    let mut b = s.len();
    while b > 0 && set.contains(&s[b - 1]) {
        b -= 1;
    }
    &s[..b]
}

/// strings.ToUpper, as far as it affects ASCII comparisons: ASCII letters, plus the two
/// non-ASCII runes whose Go upper case is ASCII (U+0131 -> 'I', U+017F -> 'S'). Other bytes are
/// copied; they cannot create or remove ASCII matches.
pub fn upper(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c < 0x80 {
            out.push(c.to_ascii_uppercase());
            i += 1;
        } else if s[i..].starts_with(&[0xC4, 0xB1]) {
            out.push(b'I');
            i += 2;
        } else if s[i..].starts_with(&[0xC5, 0xBF]) {
            out.push(b'S');
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// strings.ToLower, as far as it affects ASCII comparisons: ASCII letters, plus the two
/// non-ASCII runes whose Go lower case is ASCII (U+0130 -> 'i', U+212A -> 'k').
pub fn lower(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c < 0x80 {
            out.push(c.to_ascii_lowercase());
            i += 1;
        } else if s[i..].starts_with(&[0xC4, 0xB0]) {
            out.push(b'i');
            i += 2;
        } else if s[i..].starts_with(&[0xE2, 0x84, 0xAA]) {
            out.push(b'k');
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// The scanner's clean(): drops control characters (C0 except tab, DEL, C1) and, like
/// strings.Map, replaces each invalid UTF-8 byte with U+FFFD.
pub fn clean(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let (r, w) = decode_rune(&s[i..]);
        if r == RUNE_ERROR && w == 1 {
            out.extend_from_slice("\u{FFFD}".as_bytes());
        } else if !((r < 0x20 && r != 0x09) || r == 0x7f || (0x80..0xa0).contains(&r)) {
            out.extend_from_slice(&s[i..i + w]);
        }
        i += w;
    }
    out
}

pub fn contains(h: &[u8], n: &[u8]) -> bool {
    find(h, n).is_some()
}

pub fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() {
        return Some(0);
    }
    if n.len() > h.len() {
        return None;
    }
    let first = n[0];
    let mut i = 0;
    while i + n.len() <= h.len() {
        {
            let p = h[i..=h.len() - n.len()].iter().position(|&c| c == first)?;
            i += p;
            if &h[i..i + n.len()] == n {
                return Some(i);
            }
            i += 1;
        }
    }
    None
}

pub fn rfind(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len())
        .rev()
        .find(|&i| &h[i..i + n.len()] == n)
}

pub fn contains_any(h: &[u8], set: &[u8]) -> bool {
    h.iter().any(|c| set.contains(c))
}

pub fn count(h: &[u8], n: u8) -> usize {
    h.iter().filter(|&&c| c == n).count()
}

pub fn join(parts: &[Vec<u8>], sep: &[u8]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len() + sep.len()).sum();
    let mut out = Vec::with_capacity(total);
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(sep);
        }
        out.extend_from_slice(p);
    }
    out
}

/// filepath.Base for slash paths
pub fn base(p: &[u8]) -> &[u8] {
    if p.is_empty() {
        return b".";
    }
    let p = trim_right_set(p, b"/");
    if p.is_empty() {
        return b"/";
    }
    match p.iter().rposition(|&c| c == b'/') {
        Some(i) => &p[i + 1..],
        None => p,
    }
}

/// filepath.Ext
pub fn ext(p: &[u8]) -> &[u8] {
    let mut i = p.len();
    while i > 0 && p[i - 1] != b'/' {
        i -= 1;
        if p[i] == b'.' {
            return &p[i..];
        }
    }
    b""
}

/// filepath.Dir for clean relative slash paths
pub fn dir(p: &[u8]) -> Vec<u8> {
    match p.iter().rposition(|&c| c == b'/') {
        Some(i) => clean_path(&p[..i + 1]),
        None => b".".to_vec(),
    }
}

/// path.Clean (slash paths)
pub fn clean_path(p: &[u8]) -> Vec<u8> {
    if p.is_empty() {
        return b".".to_vec();
    }
    let rooted = p[0] == b'/';
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in p.split(|&c| c == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            if let Some(last) = parts.last() {
                if *last != b".." {
                    parts.pop();
                    continue;
                }
            }
            if rooted {
                continue;
            }
        }
        parts.push(seg);
    }
    let mut out = Vec::new();
    if rooted {
        out.push(b'/');
    }
    for (i, s) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(s);
    }
    if out.is_empty() {
        return b".".to_vec();
    }
    out
}

/// strconv.Quote (used by the flag package's %q)
pub fn quote(s: &[u8]) -> String {
    let mut out = String::from("\"");
    let mut i = 0;
    while i < s.len() {
        let (r, w) = decode_rune(&s[i..]);
        if r == RUNE_ERROR && w == 1 {
            out.push_str(&format!("\\x{:02x}", s[i]));
            i += 1;
            continue;
        }
        let ch = char::from_u32(r).unwrap_or('\u{FFFD}');
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if (0x80..0xa0).contains(&(c as u32)) => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
        i += w;
    }
    out.push('"');
    out
}
