//! Small YAML reader for CloudFormation, Kubernetes and Helm values: block mappings and
//! sequences, flow collections, quoted/plain/block scalars, anchors/aliases, multiple documents,
//! and CloudFormation short tags (!Ref X -> {"Ref": X}, !Sub s -> {"Fn::Sub": s}). Every node
//! keeps its line. Not a full YAML 1.2 parser: complex keys (`? `) and tabs as indentation are
//! not supported. Bounded depth and size; never panics; bad input gives a partial tree.

use super::model::{Node, Origin, Val, MAX_DEPTH, MAX_FILE};
use std::collections::HashMap;
use std::rc::Rc;

const MAX_NODES: usize = 1_000_000;
const MAX_JOIN: usize = 2000;

struct Ln {
    no: u32,
    ind: usize,
    text: String,
}

struct Y {
    lines: Vec<Ln>,
    i: usize,
    file: Rc<str>,
    anchors: HashMap<String, (Node, usize, usize)>,
    nodes: usize,
}

fn is_blank(t: &str) -> bool {
    let t = t.trim();
    t.is_empty() || t.starts_with('#')
}

fn is_doc_marker(l: &Ln) -> bool {
    l.ind == 0
        && (l.text == "---"
            || l.text.starts_with("--- ")
            || l.text == "..."
            || l.text.starts_with("%"))
}

/// Index of " #" comment start outside quotes.
fn comment_at(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut q: u8 = 0;
    for i in 0..b.len() {
        let c = b[i];
        if q != 0 {
            if c == q {
                q = 0;
            }
            continue;
        }
        match c {
            b'"' | b'\'' if i == 0 || matches!(b[i - 1], b' ' | b'[' | b'{' | b',' | b':') => q = c,
            b'#' if i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t' => return Some(i),
            _ => {}
        }
    }
    None
}

fn strip_comment(s: &str) -> &str {
    match comment_at(s) {
        Some(i) => s[..i].trim_end(),
        None => s.trim_end(),
    }
}

/// Position of the key/value colon in a block mapping line, if it is one.
fn map_colon(s: &str) -> Option<usize> {
    let s = strip_comment(s);
    let b = s.as_bytes();
    if b.is_empty()
        || matches!(b[0], b'[' | b'{' | b'!' | b'&' | b'*' | b'|' | b'>' | b'#')
        || (b[0] == b'-' && (b.len() == 1 || b[1] == b' '))
    {
        return None;
    }
    let mut i = 0;
    if b[0] == b'"' || b[0] == b'\'' {
        let q = b[0];
        i = 1;
        while i < b.len() {
            if b[i] == b'\\' && q == b'"' {
                i += 2;
                continue;
            }
            if b[i] == q {
                if q == b'\'' && b.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                break;
            }
            i += 1;
        }
        i += 1;
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        return if b.get(i) == Some(&b':') && (i + 1 == b.len() || b[i + 1] == b' ') {
            Some(i)
        } else {
            None
        };
    }
    while i < b.len() {
        if b[i] == b':' && (i + 1 == b.len() || b[i + 1] == b' ' || b[i + 1] == b'\t') {
            return Some(i);
        }
        if b[i] == b' ' && b.get(i + 1) == Some(&b'#') {
            return None;
        }
        i += 1;
    }
    None
}

fn unquote_key(k: &str) -> String {
    let k = k.trim();
    if k.len() >= 2
        && ((k.starts_with('"') && k.ends_with('"')) || (k.starts_with('\'') && k.ends_with('\'')))
    {
        let mut s = FlowP {
            b: k.as_bytes(),
            i: 0,
            line: 0,
        };
        if let Some(x) = s.quoted() {
            return x;
        }
    }
    k.to_string()
}

fn plain_val(s: &str) -> Val {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => Val::Null,
        "true" | "True" | "TRUE" => Val::Bool(true),
        "false" | "False" | "FALSE" => Val::Bool(false),
        _ => {
            let t = s.strip_prefix(['-', '+']).unwrap_or(s);
            if !t.is_empty()
                && t.bytes().all(|c| c.is_ascii_digit() || c == b'.')
                && t.bytes().filter(|&c| c == b'.').count() <= 1
                && !t.starts_with('.')
            {
                Val::Num(s.to_string())
            } else {
                Val::Str(s.to_string())
            }
        }
    }
}

/// CloudFormation short tag -> long form key.
fn tag_key(tag: &str) -> Option<String> {
    let t = tag.strip_prefix('!')?;
    if t.starts_with('!') || t.is_empty() {
        return None; // !!str etc.: ignore
    }
    Some(match t {
        "Ref" => "Ref".to_string(),
        "Condition" => "Condition".to_string(),
        _ => format!("Fn::{t}"),
    })
}

struct FlowP<'a> {
    b: &'a [u8],
    i: usize,
    line: u32,
}

impl FlowP<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            if self.b[self.i] == b'\n' {
                self.line += 1;
            }
            self.i += 1;
        }
    }
    fn quoted(&mut self) -> Option<String> {
        let q = *self.b.get(self.i)?;
        self.i += 1;
        let mut out = Vec::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'\n' {
                self.line += 1;
            }
            if q == b'\'' && c == b'\'' {
                if self.b.get(self.i + 1) == Some(&b'\'') {
                    out.push(b'\'');
                    self.i += 2;
                    continue;
                }
                self.i += 1;
                return Some(String::from_utf8_lossy(&out).into_owned());
            }
            if q == b'"' && c == b'"' {
                self.i += 1;
                return Some(String::from_utf8_lossy(&out).into_owned());
            }
            if q == b'"' && c == b'\\' {
                let e = *self.b.get(self.i + 1)?;
                self.i += 2;
                match e {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'0' => out.push(0),
                    b'\n' => {
                        self.line += 1;
                    }
                    b'u' | b'x' | b'U' => {
                        let n = match e {
                            b'x' => 2,
                            b'u' => 4,
                            _ => 8,
                        };
                        let h = self.b.get(self.i..self.i + n)?;
                        let cp = u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
                        self.i += n;
                        let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                        let mut t = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut t).as_bytes());
                    }
                    _ => out.push(e),
                }
                continue;
            }
            out.push(c);
            self.i += 1;
        }
        None
    }
}

impl Y {
    fn node(&mut self, v: Val, line: u32) -> Node {
        self.nodes += 1;
        Node::new(v, Origin::new(&self.file, line, "direct"))
    }

    /// Copy of an anchored node; refused when it would exceed the node budget or the depth limit.
    fn alias(&mut self, a: &str, line: u32) -> Node {
        match self.anchors.get(a) {
            Some((v, size, dep)) if *dep <= MAX_DEPTH && self.nodes + size <= MAX_NODES => {
                self.nodes += size;
                v.clone()
            }
            Some(_) => self.node(Val::Unres(format!("*{a} (alias too large)")), line),
            None => self.node(Val::Unres(format!("*{a}")), line),
        }
    }

    fn skip_blank(&mut self) {
        while self.i < self.lines.len()
            && is_blank(&self.lines[self.i].text)
            && !is_doc_marker(&self.lines[self.i])
        {
            self.i += 1;
        }
    }

    fn cur(&self) -> Option<&Ln> {
        self.lines.get(self.i).filter(|l| !is_doc_marker(l))
    }

    fn block(&mut self, min_ind: usize, depth: usize) -> Node {
        self.skip_blank();
        let line = self.cur().map(|l| l.no).unwrap_or(0);
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return self.node(Val::Unres("nesting too deep".into()), line);
        }
        let Some(l) = self.cur() else {
            return self.node(Val::Null, line);
        };
        if l.ind < min_ind {
            return self.node(Val::Null, line);
        }
        let ind = l.ind;
        let t = l.text.clone();
        if t == "-" || t.starts_with("- ") {
            self.seq(ind, depth)
        } else if map_colon(&t).is_some() {
            self.map(ind, depth)
        } else {
            let no = l.no;
            self.i += 1;
            self.inline(&t, no, ind, depth)
        }
    }

    fn map(&mut self, ind: usize, depth: usize) -> Node {
        let line0 = self.cur().map(|l| l.no).unwrap_or(0);
        let mut m: Vec<(String, Node)> = Vec::new();
        loop {
            self.skip_blank();
            let Some(l) = self.cur() else { break };
            if l.ind != ind {
                break;
            }
            let t = l.text.clone();
            let no = l.no;
            let Some(c) = map_colon(&t) else { break };
            let key = unquote_key(&t[..c]);
            let mut rest = strip_comment(&t[c + 1..]).trim().to_string();
            self.i += 1;
            let mut anchor = None;
            if rest.starts_with('&') {
                let end = rest.find(' ').unwrap_or(rest.len());
                anchor = Some(rest[1..end].to_string());
                rest = rest[end..].trim().to_string();
            }
            let mut tag = None;
            if rest.starts_with('!') {
                let end = rest.find(' ').unwrap_or(rest.len());
                tag = Some(rest[..end].to_string());
                rest = rest[end..].trim().to_string();
            }
            let val = if rest.is_empty() {
                self.skip_blank();
                match self.cur() {
                    Some(n) if n.ind > ind => self.block(ind + 1, depth + 1),
                    Some(n) if n.ind == ind && (n.text == "-" || n.text.starts_with("- ")) => {
                        self.seq(ind, depth + 1)
                    }
                    _ => self.node(Val::Null, no),
                }
            } else if rest.starts_with('|') || rest.starts_with('>') {
                self.block_scalar(&rest, ind, no)
            } else {
                self.inline(&rest, no, ind, depth + 1)
            };
            let mut val = self.wrap_tag(tag.as_deref(), val);
            if rest.is_empty() && matches!(val.v, Val::Map(_) | Val::List(_)) {
                val.o.line = no; // a block value starts at its key's line
            }
            if let Some(a) = anchor {
                let (size, dep) = measure(&val, 0);
                self.anchors.insert(a, (val.clone(), size, dep));
            }
            if key == "<<" {
                if let Val::Map(mm) = &val.v {
                    for (k, v) in mm {
                        if !m.iter().any(|(x, _)| x == k) {
                            m.push((k.clone(), v.clone()));
                        }
                    }
                    continue;
                }
            }
            m.push((key, val));
        }
        self.node(Val::Map(m), line0)
    }

    fn seq(&mut self, ind: usize, depth: usize) -> Node {
        let line0 = self.cur().map(|l| l.no).unwrap_or(0);
        let mut items = Vec::new();
        loop {
            self.skip_blank();
            let Some(l) = self.cur() else { break };
            if l.ind != ind || !(l.text == "-" || l.text.starts_with("- ")) {
                break;
            }
            let no = l.no;
            let after = &l.text[1..];
            let sp = after.len() - after.trim_start().len();
            let rest = strip_comment(after.trim_start()).to_string();
            let item_ind = ind + 1 + sp;
            if rest.is_empty() {
                self.i += 1;
                self.skip_blank();
                let it = match self.cur() {
                    Some(n) if n.ind > ind => self.block(ind + 1, depth + 1),
                    _ => self.node(Val::Null, no),
                };
                items.push(it);
                continue;
            }
            if rest == "-" || rest.starts_with("- ") || map_colon(&rest).is_some() {
                // rewrite this line as the first line of a nested block at item_ind
                let raw = after.trim_start().to_string();
                self.lines[self.i].ind = item_ind;
                self.lines[self.i].text = raw;
                let it = self.block(item_ind, depth + 1);
                items.push(it);
                continue;
            }
            self.i += 1;
            let mut r = rest.as_str();
            let mut tag = None;
            if r.starts_with('!') {
                let end = r.find(' ').unwrap_or(r.len());
                tag = Some(r[..end].to_string());
                r = r[end..].trim_start();
            }
            let it = if r.is_empty() {
                self.skip_blank();
                match self.cur() {
                    Some(n) if n.ind > ind => self.block(ind + 1, depth + 1),
                    _ => self.node(Val::Null, no),
                }
            } else if r.starts_with('|') || r.starts_with('>') {
                let r = r.to_string();
                self.block_scalar(&r, ind, no)
            } else {
                let r = r.to_string();
                self.inline(&r, no, ind, depth + 1)
            };
            let it = self.wrap_tag(tag.as_deref(), it);
            items.push(it);
        }
        self.node(Val::List(items), line0)
    }

    fn wrap_tag(&mut self, tag: Option<&str>, v: Node) -> Node {
        match tag.and_then(tag_key) {
            Some(k) => {
                let line = v.o.line;
                self.node(Val::Map(vec![(k, v)]), line)
            }
            None => v,
        }
    }

    fn block_scalar(&mut self, head: &str, ind: usize, no: u32) -> Node {
        let fold = head.starts_with('>');
        let keep = head.contains('+');
        let strip = head.contains('-');
        let mut raw: Vec<String> = Vec::new();
        let mut bind: Option<usize> = None;
        while self.i < self.lines.len() {
            let l = &self.lines[self.i];
            if l.text.trim().is_empty() {
                raw.push(String::new());
                self.i += 1;
                continue;
            }
            if l.ind <= ind || is_doc_marker(l) {
                break;
            }
            let b = *bind.get_or_insert(l.ind);
            if l.ind < b {
                break;
            }
            raw.push(format!("{}{}", " ".repeat(l.ind - b), l.text));
            self.i += 1;
        }
        // give back trailing blank lines to the structure
        while raw.last().is_some_and(|s| s.is_empty()) {
            raw.pop();
            self.i -= 1;
        }
        let mut s = if fold {
            let mut o = String::new();
            for (k, r) in raw.iter().enumerate() {
                if k > 0 {
                    o.push(
                        if r.is_empty() || raw[k - 1].is_empty() || r.starts_with(' ') {
                            '\n'
                        } else {
                            ' '
                        },
                    );
                }
                o.push_str(r);
            }
            o
        } else {
            raw.join("\n")
        };
        if !strip {
            s.push('\n');
        }
        let _ = keep;
        self.node(Val::Str(s), no)
    }

    /// Scalar, alias or flow collection starting on line `no`; may consume following lines.
    fn inline(&mut self, s: &str, no: u32, ind: usize, depth: usize) -> Node {
        let s = s.trim();
        let mut s = s.to_string();
        let mut tag = None;
        if s.starts_with('!') {
            let end = s.find(' ').unwrap_or(s.len());
            tag = Some(s[..end].to_string());
            s = s[end..].trim().to_string();
        }
        if s.starts_with('&') {
            let end = s.find(' ').unwrap_or(s.len());
            s = s[end..].trim().to_string();
        }
        let n = if let Some(a) = s.strip_prefix('*') {
            let a = a.trim();
            self.alias(a, no)
        } else if s.starts_with('[')
            || s.starts_with('{')
            || s.starts_with('"')
            || s.starts_with('\'')
        {
            let mut text = s.clone();
            let mut joined = 0;
            let mut bal = Bal::default();
            bal.feed(text.as_bytes());
            while !bal.done()
                && self.i < self.lines.len()
                && joined < MAX_JOIN
                && !is_doc_marker(&self.lines[self.i])
            {
                text.push('\n');
                text.push_str(&self.lines[self.i].text);
                bal.feed(b"\n");
                bal.feed(self.lines[self.i].text.as_bytes());
                self.i += 1;
                joined += 1;
            }
            let mut fp = FlowP {
                b: text.as_bytes(),
                i: 0,
                line: no,
            };
            let n = self.flow(&mut fp, depth);
            match n {
                Some(n) => n,
                None => self.node(Val::Str(text), no),
            }
        } else {
            let mut text = strip_comment(&s).to_string();
            // plain multi-line continuation
            while let Some(l) = self.lines.get(self.i) {
                if l.ind <= ind
                    || is_blank(&l.text)
                    || is_doc_marker(l)
                    || map_colon(&l.text).is_some()
                    || l.text.starts_with("- ")
                {
                    break;
                }
                text.push(' ');
                text.push_str(strip_comment(&l.text));
                self.i += 1;
            }
            let v = plain_val(&text);
            self.node(v, no)
        };
        self.wrap_tag(tag.as_deref(), n)
    }

    fn flow(&mut self, p: &mut FlowP, depth: usize) -> Option<Node> {
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return None;
        }
        p.ws();
        let line = p.line;
        let c = *p.b.get(p.i)?;
        match c {
            b'[' => {
                p.i += 1;
                let mut items = Vec::new();
                loop {
                    p.ws();
                    match p.b.get(p.i) {
                        None => return None,
                        Some(b']') => {
                            p.i += 1;
                            break;
                        }
                        Some(b',') => {
                            p.i += 1;
                            continue;
                        }
                        Some(b'}') => return None,
                        _ => {}
                    }
                    let before = p.i;
                    let it = self.flow(p, depth + 1)?;
                    if p.i == before {
                        return None;
                    }
                    items.push(it);
                }
                Some(self.node(Val::List(items), line))
            }
            b'{' => {
                p.i += 1;
                let mut m = Vec::new();
                loop {
                    p.ws();
                    match p.b.get(p.i) {
                        None => return None,
                        Some(b'}') => {
                            p.i += 1;
                            break;
                        }
                        Some(b',') => {
                            p.i += 1;
                            continue;
                        }
                        Some(b']') => return None,
                        _ => {}
                    }
                    let before = p.i;
                    let k = self.flow_scalar(p, true)?;
                    if p.i == before {
                        return None;
                    }
                    let key = k.text().unwrap_or_default();
                    p.ws();
                    let v = if p.b.get(p.i) == Some(&b':') {
                        p.i += 1;
                        self.flow(p, depth + 1)?
                    } else {
                        self.node(Val::Null, p.line)
                    };
                    m.push((key, v));
                }
                Some(self.node(Val::Map(m), line))
            }
            b'!' => {
                let st = p.i;
                while p.i < p.b.len() && !matches!(p.b[p.i], b' ' | b',' | b']' | b'}' | b'\n') {
                    p.i += 1;
                }
                let tag = String::from_utf8_lossy(&p.b[st..p.i]).into_owned();
                let inner = self.flow(p, depth + 1)?;
                Some(self.wrap_tag(Some(&tag), inner))
            }
            _ => self.flow_scalar(p, false),
        }
    }

    fn flow_scalar(&mut self, p: &mut FlowP, key: bool) -> Option<Node> {
        p.ws();
        let line = p.line;
        match p.b.get(p.i)? {
            b'"' | b'\'' => {
                let s = p.quoted()?;
                Some(self.node(Val::Str(s), line))
            }
            b'*' => {
                let st = p.i + 1;
                while p.i < p.b.len() && !matches!(p.b[p.i], b',' | b']' | b'}' | b' ' | b'\n') {
                    p.i += 1;
                }
                let a = String::from_utf8_lossy(&p.b[st..p.i]).into_owned();
                Some(self.alias(&a, line))
            }
            _ => {
                let st = p.i;
                while p.i < p.b.len() {
                    let c = p.b[p.i];
                    if matches!(c, b',' | b']' | b'}' | b'\n') {
                        break;
                    }
                    if key
                        && c == b':'
                        && matches!(
                            p.b.get(p.i + 1),
                            None | Some(b' ') | Some(b',') | Some(b'}') | Some(b']') | Some(b'\n')
                        )
                    {
                        break;
                    }
                    p.i += 1;
                }
                let t = String::from_utf8_lossy(&p.b[st..p.i]).trim().to_string();
                let v = if key { Val::Str(t) } else { plain_val(&t) };
                Some(self.node(v, line))
            }
        }
    }
}

/// Bracket/quote state over text fed in pieces (for joining flow collections over lines).
#[derive(Default)]
struct Bal {
    depth: i64,
    q: u8,
    prev: u8,
    esc: bool,
    pending_quote: bool,
    comment: bool,
}

impl Bal {
    fn feed(&mut self, b: &[u8]) {
        for &c in b {
            if self.comment {
                if c == b'\n' {
                    self.comment = false;
                }
                self.prev = c;
                continue;
            }
            if self.q != 0 {
                if self.esc {
                    self.esc = false;
                } else if self.q == b'"' && c == b'\\' {
                    self.esc = true;
                } else if self.pending_quote {
                    // '' inside a single-quoted string is an escaped quote
                    self.pending_quote = false;
                    if c != b'\'' {
                        self.q = 0;
                        self.after_close(c);
                        continue;
                    }
                } else if c == self.q {
                    if self.q == b'\'' {
                        self.pending_quote = true;
                    } else {
                        self.q = 0;
                    }
                }
                self.prev = c;
                continue;
            }
            self.after_close(c);
        }
    }
    fn after_close(&mut self, c: u8) {
        match c {
            b'"' | b'\'' if matches!(self.prev, 0 | b' ' | b'[' | b'{' | b',' | b':' | b'\n') => {
                self.q = c
            }
            b'[' | b'{' => self.depth += 1,
            b']' | b'}' => self.depth -= 1,
            b'#' if self.prev == b' ' && self.depth > 0 => self.comment = true,
            _ => {}
        }
        self.prev = c;
    }
    fn done(&self) -> bool {
        (self.q == 0 || self.pending_quote) && self.depth <= 0
    }
}

fn measure(n: &Node, d: usize) -> (usize, usize) {
    match &n.v {
        Val::Map(m) => m.iter().fold((1, d), |(s, dep), (_, v)| {
            let (a, b) = measure(v, d + 1);
            (s + a, dep.max(b))
        }),
        Val::List(l) => l.iter().fold((1, d), |(s, dep), v| {
            let (a, b) = measure(v, d + 1);
            (s + a, dep.max(b))
        }),
        _ => (1, d),
    }
}

/// Parses all documents. Each document is (first line, root node).
pub fn parse(src: &[u8], file: &Rc<str>) -> Vec<Node> {
    if src.len() > MAX_FILE {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(src);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let lines: Vec<Ln> = text
        .split('\n')
        .enumerate()
        .map(|(k, l)| {
            let l = l.strip_suffix('\r').unwrap_or(l);
            let ind = l.len() - l.trim_start_matches(' ').len();
            Ln {
                no: k as u32 + 1,
                ind,
                text: l[ind..].to_string(),
            }
        })
        .collect();
    let mut y = Y {
        lines,
        i: 0,
        file: file.clone(),
        anchors: HashMap::new(),
        nodes: 0,
    };
    let mut docs = Vec::new();
    while y.i < y.lines.len() {
        y.skip_blank();
        if y.i >= y.lines.len() {
            break;
        }
        if is_doc_marker(&y.lines[y.i]) {
            let t = y.lines[y.i].text.clone();
            y.i += 1;
            if let Some(rest) = t.strip_prefix("--- ") {
                let rest = strip_comment(rest).trim();
                if !rest.is_empty() && !rest.starts_with('|') && !rest.starts_with('>') {
                    let no = y.lines[y.i - 1].no;
                    let n = y.inline(rest, no, 0, 0);
                    docs.push(n);
                }
            }
            continue;
        }
        let start = y.i;
        let n = y.block(0, 0);
        docs.push(n);
        if y.i == start {
            y.i += 1; // no progress on a malformed line: skip it
        }
        if y.nodes > MAX_NODES {
            break;
        }
    }
    docs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Vec<Node> {
        parse(s.as_bytes(), &Rc::from("t.yaml"))
    }

    #[test]
    fn basic_structures() {
        let d = p("a: 1\nb:\n  c: \"x\" # c\n  d: [1, 'two', {e: f}]\nl:\n- x\n- k: v\n  k2: !Ref P\n---\nkind: X\n");
        assert_eq!(d.len(), 2);
        let n = &d[0];
        assert_eq!(n.path(&["b", "c"]).unwrap().str(), Some("x"));
        assert_eq!(n.path(&["b", "c"]).unwrap().o.line, 3);
        assert_eq!(
            n.path(&["b", "d"]).unwrap().items()[2]
                .get("e")
                .unwrap()
                .str(),
            Some("f")
        );
        let l = n.get("l").unwrap().items();
        assert_eq!(l[0].str(), Some("x"));
        assert_eq!(l[1].path(&["k2", "Ref"]).unwrap().str(), Some("P"));
        assert_eq!(l[1].get("k2").unwrap().o.line, 8);
        assert_eq!(d[1].get("kind").unwrap().str(), Some("X"));
    }

    #[test]
    fn block_scalars_tags_anchors() {
        let d = p("k: |\n  -----BEGIN X-----\n  abc\n\nn: >-\n  a\n  b\ns: !Sub\n  - '${A}'\n  - {A: !Ref B}\nbase: &b {x: 1}\nuse:\n  <<: *b\n  y: 2\nurl: http://a:b\n");
        let n = &d[0];
        assert_eq!(n.get("k").unwrap().str(), Some("-----BEGIN X-----\nabc\n"));
        assert_eq!(n.get("n").unwrap().str(), Some("a b"));
        assert_eq!(n.path(&["s", "Fn::Sub"]).unwrap().items().len(), 2);
        assert_eq!(n.path(&["use", "x"]).unwrap().str(), Some("1"));
        assert_eq!(n.get("url").unwrap().str(), Some("http://a:b"));
    }

    #[test]
    fn malformed_does_not_panic() {
        for s in [
            "a: [1, 2",
            "- - - x",
            ":",
            "a:\n  - b: [\n",
            "\"unterminated",
            "a: *missing",
            "  x: 1\ny",
            "- !Ref",
            "{a: b",
            "a: |\n",
            "? x\n: y",
        ] {
            let _ = p(s);
        }
        let deep = "[".repeat(5000);
        let _ = p(&deep);
        let nested: String = (0..300).map(|i| format!("{}k:\n", " ".repeat(i))).collect();
        let _ = p(&nested);
    }
}
