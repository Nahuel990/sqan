//! Go RE2 pattern compatibility on top of the `regex` crate (bytes API).
//!
//! Go: \w \d \s \b are ASCII-only (\s = [\t\n\f\r ], no \v); `.` and negated classes match any
//! rune including an invalid UTF-8 byte; (?i) uses Unicode simple case folding.
//! The translation keeps Unicode mode (for the same case folding), spells the Perl classes as
//! explicit ASCII classes, and moves `.` / negated classes / \S / \b into (?-u:...) so that they
//! match single bytes (equivalent span-wise, and they also match invalid UTF-8 like Go).

use regex::bytes::{Regex, RegexBuilder};

pub fn translate(go: &str) -> String {
    let c: Vec<char> = go.chars().collect();
    let mut out = String::with_capacity(go.len() * 2);
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch == '\\' {
            let e = c[i + 1];
            match e {
                'w' => out.push_str("[0-9A-Za-z_]"),
                'd' => out.push_str("[0-9]"),
                's' => out.push_str("[\\t\\n\\f\\r ]"),
                'S' => out.push_str("(?-u:[^\\t\\n\\f\\r ])"),
                'b' => out.push_str("(?-u:\\b)"),
                'W' | 'D' | 'B' | 'p' | 'P' => panic!("unsupported escape in {go}"),
                _ => {
                    out.push('\\');
                    out.push(e);
                }
            }
            i += 2;
            continue;
        }
        if ch == '.' {
            out.push_str("(?-u:[^\\n])");
            i += 1;
            continue;
        }
        if ch == '[' {
            i += 1;
            let neg = i < c.len() && c[i] == '^';
            if neg {
                out.push_str("(?-u:[^");
                i += 1;
            } else {
                out.push('[');
            }
            if i < c.len() && c[i] == ']' {
                out.push_str("\\]");
                i += 1;
            }
            loop {
                let ch = c[i];
                if ch == ']' {
                    out.push(']');
                    if neg {
                        out.push(')');
                    }
                    i += 1;
                    break;
                }
                if ch == '\\' {
                    let e = c[i + 1];
                    match e {
                        'w' => out.push_str("0-9A-Za-z_"),
                        'd' => out.push_str("0-9"),
                        's' => out.push_str("\\t\\n\\f\\r "),
                        'W' | 'D' | 'S' | 'B' | 'p' | 'P' => {
                            panic!("unsupported class escape in {go}")
                        }
                        _ => {
                            out.push('\\');
                            out.push(e);
                        }
                    }
                    i += 2;
                    continue;
                }
                if ch == '[' || ch == '&' || ch == '~' {
                    out.push('\\');
                }
                out.push(ch);
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

pub fn re(go: &str) -> Regex {
    RegexBuilder::new(&translate(go))
        .size_limit(256 << 20)
        .dfa_size_limit(64 << 20)
        .build()
        .unwrap_or_else(|e| panic!("bad pattern {go}: {e}"))
}

/// regexp.QuoteMeta
pub fn quote_meta(s: &[u8]) -> String {
    let mut out = String::new();
    for &b in s {
        if br"\.+*?()|[]{}^$".contains(&b) {
            out.push('\\');
        }
        out.push(b as char);
    }
    out
}

/// Regexp.FindStringSubmatch: Some(groups) with "" for groups that did not participate.
pub fn submatch<'a>(re: &Regex, s: &'a [u8]) -> Option<Vec<&'a [u8]>> {
    re.captures(s).map(|c| {
        (0..c.len())
            .map(|i| c.get(i).map_or(&b""[..], |m| m.as_bytes()))
            .collect()
    })
}

/// Regexp.FindAllStringSubmatch
pub fn submatch_all<'a>(re: &Regex, s: &'a [u8]) -> Vec<Vec<&'a [u8]>> {
    re.captures_iter(s)
        .map(|c| {
            (0..c.len())
                .map(|i| c.get(i).map_or(&b""[..], |m| m.as_bytes()))
                .collect()
        })
        .collect()
}

/// Regexp.Split(s, -1)
pub fn split<'a>(re: &Regex, s: &'a [u8]) -> Vec<&'a [u8]> {
    if s.is_empty() {
        return vec![&s[..0]];
    }
    let mut out = Vec::new();
    let mut beg = 0;
    let mut end = 0;
    for m in re.find_iter(s) {
        end = m.start();
        if m.end() != 0 {
            out.push(&s[beg..end]);
        }
        beg = m.end();
    }
    if end != s.len() {
        out.push(&s[beg..]);
    }
    out
}
