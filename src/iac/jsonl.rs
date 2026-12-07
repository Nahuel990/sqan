//! JSON reader that keeps the line of every value (CloudFormation JSON, ARM templates,
//! .tfvars.json). Bounded depth, never panics; malformed input returns Err.

use super::model::{Node, Origin, Val, MAX_DEPTH, MAX_FILE};
use std::rc::Rc;

struct P<'a> {
    s: &'a [u8],
    i: usize,
    line: u32,
    file: Rc<str>,
}

impl P<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() {
            match self.s[self.i] {
                b'\n' => {
                    self.line += 1;
                    self.i += 1
                }
                b' ' | b'\t' | b'\r' => self.i += 1,
                _ => break,
            }
        }
    }
    fn err<T>(&self, m: &str) -> Result<T, String> {
        Err(format!("{m} at line {}", self.line))
    }
    fn node(&self, v: Val, line: u32) -> Node {
        Node::new(v, Origin::new(&self.file, line, "direct"))
    }
    fn value(&mut self, depth: usize) -> Result<Node, String> {
        if depth > MAX_DEPTH {
            return self.err("nesting too deep");
        }
        self.ws();
        let line = self.line;
        match self.s.get(self.i) {
            None => self.err("unexpected end"),
            Some(b'{') => {
                self.i += 1;
                let mut m = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(self.node(Val::Map(m), line));
                }
                loop {
                    self.ws();
                    if self.s.get(self.i) != Some(&b'"') {
                        return self.err("expected key");
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return self.err("expected ':'");
                    }
                    self.i += 1;
                    let v = self.value(depth + 1)?;
                    m.push((k, v));
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(self.node(Val::Map(m), line));
                        }
                        _ => return self.err("expected ',' or '}'"),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(self.node(Val::List(a), line));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(self.node(Val::List(a), line));
                        }
                        _ => return self.err("expected ',' or ']'"),
                    }
                }
            }
            Some(b'"') => {
                let s = self.string()?;
                Ok(self.node(Val::Str(s), line))
            }
            Some(b't') if self.s[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(self.node(Val::Bool(true), line))
            }
            Some(b'f') if self.s[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(self.node(Val::Bool(false), line))
            }
            Some(b'n') if self.s[self.i..].starts_with(b"null") => {
                self.i += 4;
                Ok(self.node(Val::Null, line))
            }
            Some(c) if *c == b'-' || c.is_ascii_digit() => {
                let st = self.i;
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                let t = String::from_utf8_lossy(&self.s[st..self.i]).into_owned();
                if t.parse::<f64>().is_err() {
                    return self.err("bad number");
                }
                Ok(self.node(Val::Num(t), line))
            }
            _ => self.err("unexpected character"),
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let h = self.s.get(self.i..self.i + 4).ok_or("short \\u escape")?;
        let t = std::str::from_utf8(h).map_err(|_| "bad \\u escape".to_string())?;
        let v = u32::from_str_radix(t, 16).map_err(|_| "bad \\u escape".to_string())?;
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(&c) = self.s.get(self.i) else {
                return self.err("unterminated string");
            };
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(String::from_utf8_lossy(&out).into_owned());
                }
                b'\\' => {
                    self.i += 1;
                    let Some(&e) = self.s.get(self.i) else {
                        return self.err("unterminated string");
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp)
                                && self.s.get(self.i..self.i + 2) == Some(b"\\u")
                            {
                                let save = self.i;
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                } else {
                                    self.i = save;
                                }
                            }
                            let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                            let mut b = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                        }
                        _ => return self.err("bad escape"),
                    }
                }
                b'\n' => return self.err("newline in string"),
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }
}

pub fn parse(s: &[u8], file: &Rc<str>) -> Result<Node, String> {
    if s.len() > MAX_FILE {
        return Err("file too large".into());
    }
    let s = s.strip_prefix(b"\xef\xbb\xbf").unwrap_or(s);
    let mut p = P {
        s,
        i: 0,
        line: 1,
        file: file.clone(),
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != s.len() {
        return p.err("trailing data");
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_and_errors() {
        let f: Rc<str> = Rc::from("x.json");
        let n = parse(b"{\n \"a\": [1,\n  \"x\"],\n \"b\": {\"c\": true}\n}", &f).unwrap();
        assert_eq!(n.get("a").unwrap().items()[1].o.line, 3);
        assert_eq!(n.path(&["b", "c"]).unwrap().v, Val::Bool(true));
        for bad in [
            &b"{"[..],
            b"[1,",
            b"\"\\u12",
            b"{\"a\" 1}",
            b"tru",
            b"-",
            b"[1]]",
            b"\"\\ud800\\u",
        ] {
            assert!(parse(bad, &f).is_err());
        }
        assert!(parse("[".repeat(500).as_bytes(), &f).is_err());
    }
}
