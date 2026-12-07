//! HCL (Terraform) lexer and parser: bodies, blocks, attributes and the expression subset the
//! evaluator understands (literals, templates, heredocs, references, calls, lists, objects,
//! conditionals, comparisons). for-expressions and template directives are kept as `Other`.
//! Bounded depth; never panics; parse errors skip to the next line.

use super::model::MAX_DEPTH;

#[derive(Debug, Clone, PartialEq)]
pub enum TPart {
    Lit(String),
    E(E),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Attr(String),
    Index(E),
    Splat,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Null,
    Bool(bool),
    Num(String),
    Tmpl(Vec<TPart>),
    Ref(String, Vec<Step>),
    Call(String, Vec<E>),
    List(Vec<E>),
    Obj(Vec<(E, E)>),
    Cond(Box<E>, Box<E>, Box<E>),
    Bin(&'static str, Box<E>, Box<E>),
    Not(Box<E>),
    Neg(Box<E>),
    Index(Box<E>, Box<E>),
    Other(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct E {
    pub e: Expr,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Attr {
    pub name: String,
    pub line: u32,
    pub expr: E,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub typ: String,
    pub labels: Vec<String>,
    pub line: u32,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Body {
    pub attrs: Vec<Attr>,
    pub blocks: Vec<Block>,
}

impl Body {
    pub fn attr(&self, n: &str) -> Option<&Attr> {
        self.attrs.iter().rev().find(|a| a.name == n)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum TT {
    Ident(String),
    Num(String),
    Str(Vec<TTPart>),
    P(&'static str),
    NL,
    Eof,
}

#[derive(Debug, Clone, PartialEq)]
enum TTPart {
    Lit(String),
    Interp(Vec<Tok>),
    Directive,
}

#[derive(Debug, Clone, PartialEq)]
struct Tok {
    t: TT,
    line: u32,
}

const PUNCT: &[&str] = &[
    "==", "!=", "<=", ">=", "&&", "||", "=>", "...", "=", "{", "}", "[", "]", "(", ")", ",", ".",
    ":", "?", "!", "+", "-", "*", "/", "%", "<", ">",
];

struct Lx<'a> {
    b: &'a [u8],
    i: usize,
    line: u32,
    depth: usize,
}

impl Lx<'_> {
    fn skip_ws_comments(&mut self) {
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b' ' || c == b'\t' || c == b'\r' {
                self.i += 1;
            } else if c == b'#' || (c == b'/' && self.b.get(self.i + 1) == Some(&b'/')) {
                while self.i < self.b.len() && self.b[self.i] != b'\n' {
                    self.i += 1;
                }
            } else if c == b'/' && self.b.get(self.i + 1) == Some(&b'*') {
                self.i += 2;
                while self.i < self.b.len()
                    && !(self.b[self.i] == b'*' && self.b.get(self.i + 1) == Some(&b'/'))
                {
                    if self.b[self.i] == b'\n' {
                        self.line += 1;
                    }
                    self.i += 1;
                }
                self.i = (self.i + 2).min(self.b.len());
            } else {
                break;
            }
        }
    }

    fn next(&mut self) -> Tok {
        self.skip_ws_comments();
        let line = self.line;
        let Some(&c) = self.b.get(self.i) else {
            return Tok { t: TT::Eof, line };
        };
        if c == b'\n' {
            self.i += 1;
            self.line += 1;
            return Tok { t: TT::NL, line };
        }
        if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            let st = self.i;
            while self.i < self.b.len()
                && (self.b[self.i].is_ascii_alphanumeric()
                    || matches!(self.b[self.i], b'_' | b'-')
                    || self.b[self.i] >= 0x80)
            {
                self.i += 1;
            }
            return Tok {
                t: TT::Ident(String::from_utf8_lossy(&self.b[st..self.i]).into_owned()),
                line,
            };
        }
        if c.is_ascii_digit() {
            let st = self.i;
            while self.i < self.b.len() {
                let d = self.b[self.i];
                if d.is_ascii_digit()
                    || d == b'.' && self.b.get(self.i + 1).is_some_and(|x| x.is_ascii_digit())
                {
                    self.i += 1;
                } else if (d == b'e' || d == b'E')
                    && self
                        .b
                        .get(self.i + 1)
                        .is_some_and(|x| x.is_ascii_digit() || *x == b'+' || *x == b'-')
                {
                    self.i += 2;
                } else {
                    break;
                }
            }
            return Tok {
                t: TT::Num(String::from_utf8_lossy(&self.b[st..self.i]).into_owned()),
                line,
            };
        }
        if c == b'"' {
            self.i += 1;
            let parts = self.template(true, None);
            return Tok {
                t: TT::Str(parts),
                line,
            };
        }
        if c == b'<' && self.b.get(self.i + 1) == Some(&b'<') {
            let mut j = self.i + 2;
            let indent = self.b.get(j) == Some(&b'-');
            if indent {
                j += 1;
            }
            let st = j;
            while j < self.b.len() && (self.b[j].is_ascii_alphanumeric() || self.b[j] == b'_') {
                j += 1;
            }
            if j > st && self.b.get(j) == Some(&b'\n') || (j > st && self.b.get(j) == Some(&b'\r'))
            {
                let marker = String::from_utf8_lossy(&self.b[st..j]).into_owned();
                while j < self.b.len() && self.b[j] != b'\n' {
                    j += 1;
                }
                self.i = j + 1;
                self.line += 1;
                let parts = self.template(false, Some((&marker, indent)));
                return Tok {
                    t: TT::Str(parts),
                    line,
                };
            }
        }
        for p in PUNCT {
            if self.b[self.i..].starts_with(p.as_bytes()) {
                self.i += p.len();
                return Tok { t: TT::P(p), line };
            }
        }
        self.i += 1;
        Tok {
            t: TT::P("?unknown"),
            line,
        }
    }

    /// Reads a template: a quoted string body (quoted = true, stops at '"') or heredoc lines
    /// until the marker line.
    fn template(&mut self, quoted: bool, heredoc: Option<(&str, bool)>) -> Vec<TTPart> {
        let mut parts = Vec::new();
        let mut lit: Vec<u8> = Vec::new();
        let mut at_line_start = true;
        loop {
            if !quoted && at_line_start {
                if let Some((m, _)) = heredoc {
                    let mut j = self.i;
                    while j < self.b.len() && (self.b[j] == b' ' || self.b[j] == b'\t') {
                        j += 1;
                    }
                    let st = j;
                    while j < self.b.len() && self.b[j] != b'\n' && self.b[j] != b'\r' {
                        j += 1;
                    }
                    if &self.b[st..j] == m.as_bytes() {
                        self.i = j;
                        break;
                    }
                }
                at_line_start = false;
            }
            let Some(&c) = self.b.get(self.i) else { break };
            if quoted && c == b'"' {
                self.i += 1;
                break;
            }
            if quoted && c == b'\n' {
                break; // unterminated
            }
            if quoted && c == b'\\' {
                let e = self.b.get(self.i + 1).copied().unwrap_or(b'\\');
                self.i += 2;
                match e {
                    b'n' => lit.push(b'\n'),
                    b't' => lit.push(b'\t'),
                    b'r' => lit.push(b'\r'),
                    b'u' | b'U' => {
                        let n = if e == b'u' { 4 } else { 8 };
                        let h = self
                            .b
                            .get(self.i..(self.i + n).min(self.b.len()))
                            .unwrap_or(b"");
                        let cp = std::str::from_utf8(h)
                            .ok()
                            .and_then(|t| u32::from_str_radix(t, 16).ok())
                            .and_then(char::from_u32)
                            .unwrap_or('\u{FFFD}');
                        self.i = (self.i + n).min(self.b.len());
                        let mut t = [0u8; 4];
                        lit.extend_from_slice(cp.encode_utf8(&mut t).as_bytes());
                    }
                    _ => lit.push(e),
                }
                continue;
            }
            if (c == b'$' || c == b'%')
                && self.b.get(self.i + 1) == Some(&c)
                && self.b.get(self.i + 2) == Some(&b'{')
            {
                lit.push(c);
                lit.push(b'{');
                self.i += 3;
                continue;
            }
            if (c == b'$' || c == b'%') && self.b.get(self.i + 1) == Some(&b'{') {
                if !lit.is_empty() {
                    parts.push(TTPart::Lit(String::from_utf8_lossy(&lit).into_owned()));
                    lit.clear();
                }
                self.i += 2;
                if self.b.get(self.i) == Some(&b'~') {
                    self.i += 1;
                }
                let mut toks = Vec::new();
                let mut depth = 0usize;
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    self.i = self.b.len();
                    break;
                }
                loop {
                    self.skip_ws_comments();
                    if depth == 0 && self.b[self.i.min(self.b.len())..].starts_with(b"~}") {
                        self.i += 2;
                        break;
                    }
                    let t = self.next();
                    match &t.t {
                        TT::Eof => break,
                        TT::P("{") => depth += 1,
                        TT::P("}") if depth == 0 => break,
                        TT::P("}") => depth -= 1,
                        _ => {}
                    }
                    toks.push(t);
                }
                self.depth -= 1;
                if c == b'%' {
                    parts.push(TTPart::Directive);
                } else {
                    parts.push(TTPart::Interp(toks));
                }
                continue;
            }
            if c == b'\n' {
                self.line += 1;
                at_line_start = true;
            }
            lit.push(c);
            self.i += 1;
        }
        if !lit.is_empty() {
            let mut s = String::from_utf8_lossy(&lit).into_owned();
            if let Some((_, true)) = heredoc {
                s = dedent(&s);
            }
            parts.push(TTPart::Lit(s));
        }
        parts
    }
}

fn dedent(s: &str) -> String {
    let min = s
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    s.split('\n')
        .map(|l| {
            if l.len() >= min {
                &l[min..]
            } else {
                l.trim_start()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn lex(b: &[u8]) -> Vec<Tok> {
    let mut lx = Lx {
        b,
        i: 0,
        line: 1,
        depth: 0,
    };
    let mut out = Vec::new();
    loop {
        let t = lx.next();
        let end = t.t == TT::Eof;
        out.push(t);
        if end {
            break;
        }
    }
    out
}

struct Ps {
    t: Vec<Tok>,
    i: usize,
    nest: usize,
}

type R<T> = Result<T, ()>;

impl Ps {
    fn peek_raw(&self) -> &TT {
        self.t.get(self.i).map(|t| &t.t).unwrap_or(&TT::Eof)
    }
    fn skip_nl_if_nested(&mut self) {
        if self.nest > 0 {
            while self.peek_raw() == &TT::NL {
                self.i += 1;
            }
        }
    }
    fn peek(&mut self) -> TT {
        self.skip_nl_if_nested();
        self.peek_raw().clone()
    }
    fn line(&self) -> u32 {
        self.t
            .get(self.i)
            .or(self.t.last())
            .map(|t| t.line)
            .unwrap_or(1)
    }
    fn bump(&mut self) -> TT {
        self.skip_nl_if_nested();
        let t = self.peek_raw().clone();
        if self.i < self.t.len() {
            self.i += 1;
        }
        t
    }
    fn is_p(&mut self, p: &str) -> bool {
        matches!(self.peek(), TT::P(x) if x == p)
    }
    fn expect(&mut self, p: &str) -> R<()> {
        if self.is_p(p) {
            self.bump();
            Ok(())
        } else {
            Err(())
        }
    }

    fn body(&mut self, depth: usize, top: bool) -> Body {
        let mut b = Body::default();
        loop {
            while self.peek_raw() == &TT::NL {
                self.i += 1;
            }
            match self.peek_raw().clone() {
                TT::Eof => break,
                TT::P("}") if !top => break,
                TT::Ident(name) => {
                    let line = self.line();
                    let save = self.i;
                    self.i += 1;
                    match self.peek_raw().clone() {
                        TT::P("=") | TT::P(":") => {
                            self.i += 1;
                            let start = self.i;
                            match self.expr(depth + 1) {
                                Ok(e)
                                    if matches!(self.peek_raw(), TT::NL | TT::Eof | TT::P("}")) =>
                                {
                                    b.attrs.push(Attr {
                                        name,
                                        line,
                                        expr: e,
                                    })
                                }
                                _ => {
                                    self.i = start;
                                    self.recover();
                                    b.attrs.push(Attr {
                                        name,
                                        line,
                                        expr: E {
                                            e: Expr::Other("unparsed".into()),
                                            line,
                                        },
                                    });
                                }
                            }
                        }
                        _ => {
                            self.i = save + 1;
                            let mut labels = Vec::new();
                            let mut ok = false;
                            loop {
                                match self.peek_raw().clone() {
                                    TT::Ident(l) => {
                                        labels.push(l);
                                        self.i += 1;
                                    }
                                    TT::Str(parts) => {
                                        labels.push(
                                            parts
                                                .iter()
                                                .map(|p| {
                                                    if let TTPart::Lit(s) = p {
                                                        s.as_str()
                                                    } else {
                                                        ""
                                                    }
                                                })
                                                .collect(),
                                        );
                                        self.i += 1;
                                    }
                                    TT::P("{") => {
                                        self.i += 1;
                                        ok = true;
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                            if !ok || depth > MAX_DEPTH {
                                self.recover();
                                continue;
                            }
                            let inner = self.body(depth + 1, false);
                            if self.peek_raw() == &TT::P("}") {
                                self.i += 1;
                            }
                            b.blocks.push(Block {
                                typ: name,
                                labels,
                                line,
                                body: inner,
                            });
                        }
                    }
                }
                _ => {
                    let before = self.i;
                    self.recover();
                    if self.i == before {
                        self.i += 1;
                    }
                }
            }
        }
        b
    }

    /// Skips to the end of the current line, over balanced brackets.
    fn recover(&mut self) {
        let mut depth = 0i64;
        while self.i < self.t.len() {
            match &self.t[self.i].t {
                TT::Eof => return,
                TT::NL if depth <= 0 => return,
                TT::P("{") | TT::P("[") | TT::P("(") => depth += 1,
                TT::P("}") | TT::P("]") | TT::P(")") => {
                    if depth <= 0 {
                        return;
                    }
                    depth -= 1
                }
                _ => {}
            }
            self.i += 1;
        }
    }

    fn expr(&mut self, d: usize) -> R<E> {
        if d > MAX_DEPTH {
            return Err(());
        }
        let c = self.binary(d, 0)?;
        if self.is_p("?") {
            self.bump();
            let a = self.expr(d + 1)?;
            self.expect(":")?;
            let b = self.expr(d + 1)?;
            let line = c.line;
            return Ok(E {
                e: Expr::Cond(Box::new(c), Box::new(a), Box::new(b)),
                line,
            });
        }
        Ok(c)
    }

    fn binary(&mut self, d: usize, lvl: usize) -> R<E> {
        const LV: &[&[&str]] = &[
            &["||"],
            &["&&"],
            &["==", "!="],
            &["<", ">", "<=", ">="],
            &["+", "-"],
            &["*", "/", "%"],
        ];
        if lvl >= LV.len() {
            return self.unary(d);
        }
        let mut l = self.binary(d + 1, lvl + 1)?;
        loop {
            let op = match self.peek() {
                TT::P(p) if LV[lvl].contains(&p) => p,
                _ => break,
            };
            self.bump();
            let r = self.binary(d + 1, lvl + 1)?;
            let line = l.line;
            l = E {
                e: Expr::Bin(op, Box::new(l), Box::new(r)),
                line,
            };
        }
        Ok(l)
    }

    fn unary(&mut self, d: usize) -> R<E> {
        if d > MAX_DEPTH {
            return Err(());
        }
        let line = self.line();
        if self.is_p("!") {
            self.bump();
            let e = self.unary(d + 1)?;
            return Ok(E {
                e: Expr::Not(Box::new(e)),
                line,
            });
        }
        if self.is_p("-") {
            self.bump();
            let e = self.unary(d + 1)?;
            return Ok(E {
                e: Expr::Neg(Box::new(e)),
                line,
            });
        }
        let p = self.primary(d)?;
        self.postfix(p, d)
    }

    fn postfix(&mut self, mut p: E, d: usize) -> R<E> {
        loop {
            // postfix operators never continue across a newline at body level
            if self.nest == 0 && self.peek_raw() == &TT::NL {
                return Ok(p);
            }
            if self.is_p(".") {
                self.bump();
                let step = match self.bump() {
                    TT::Ident(n) => Step::Attr(n),
                    TT::Num(n) => Step::Index(E {
                        e: Expr::Num(n),
                        line: p.line,
                    }),
                    TT::P("*") => Step::Splat,
                    _ => return Err(()),
                };
                p = push_step(p, step);
            } else if self.is_p("[") {
                self.bump();
                self.nest += 1;
                let r = if self.is_p("*") {
                    self.bump();
                    Ok(Step::Splat)
                } else {
                    self.expr(d + 1).map(Step::Index)
                };
                let close = self.expect("]");
                self.nest -= 1;
                let step = r?;
                close?;
                p = push_step(p, step);
            } else {
                return Ok(p);
            }
        }
    }

    fn primary(&mut self, d: usize) -> R<E> {
        let line = self.line();
        match self.bump() {
            TT::Num(n) => Ok(E {
                e: Expr::Num(n),
                line,
            }),
            TT::Str(parts) => {
                let mut out = Vec::new();
                for p in parts {
                    match p {
                        TTPart::Lit(s) => out.push(TPart::Lit(s)),
                        TTPart::Directive => {
                            return Ok(E {
                                e: Expr::Other("template directive".into()),
                                line,
                            })
                        }
                        TTPart::Interp(toks) => {
                            let mut sub = Ps {
                                t: toks,
                                i: 0,
                                nest: 1,
                            };
                            sub.t.push(Tok { t: TT::Eof, line });
                            let e = sub.expr(d + 1)?;
                            out.push(TPart::E(e));
                        }
                    }
                }
                Ok(E {
                    e: Expr::Tmpl(out),
                    line,
                })
            }
            TT::Ident(n) => match n.as_str() {
                "true" => Ok(E {
                    e: Expr::Bool(true),
                    line,
                }),
                "false" => Ok(E {
                    e: Expr::Bool(false),
                    line,
                }),
                "null" => Ok(E {
                    e: Expr::Null,
                    line,
                }),
                _ => {
                    if self.peek_raw() == &TT::P("(") {
                        self.i += 1;
                        self.nest += 1;
                        let mut args = Vec::new();
                        let r = (|| -> R<()> {
                            loop {
                                if self.is_p(")") {
                                    self.bump();
                                    return Ok(());
                                }
                                args.push(self.expr(d + 1)?);
                                if self.is_p("...") {
                                    self.bump();
                                }
                                if self.is_p(",") {
                                    self.bump();
                                } else if !self.is_p(")") {
                                    return Err(());
                                }
                            }
                        })();
                        self.nest -= 1;
                        r?;
                        Ok(E {
                            e: Expr::Call(n, args),
                            line,
                        })
                    } else {
                        Ok(E {
                            e: Expr::Ref(n, Vec::new()),
                            line,
                        })
                    }
                }
            },
            TT::P("(") => {
                self.nest += 1;
                let r = self.expr(d + 1);
                let c = self.expect(")");
                self.nest -= 1;
                c?;
                r
            }
            TT::P("[") => {
                self.nest += 1;
                let r = self.list(d);
                self.nest -= 1;
                r.map(|items| E { e: items, line })
            }
            TT::P("{") => {
                self.nest += 1;
                let r = self.object(d);
                self.nest -= 1;
                r.map(|e| E { e, line })
            }
            _ => Err(()),
        }
    }

    fn skip_balanced(&mut self, close: &str) -> R<()> {
        let mut depth = 0usize;
        loop {
            match self.bump() {
                TT::Eof => return Err(()),
                TT::P("[") | TT::P("{") | TT::P("(") => depth += 1,
                TT::P(p) if (p == "]" || p == "}" || p == ")") => {
                    if depth == 0 {
                        return if p == close { Ok(()) } else { Err(()) };
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
    }

    fn list(&mut self, d: usize) -> R<Expr> {
        if matches!(self.peek(), TT::Ident(ref x) if x == "for") {
            self.skip_balanced("]")?;
            return Ok(Expr::Other("for expression".into()));
        }
        let mut items = Vec::new();
        loop {
            if self.is_p("]") {
                self.bump();
                return Ok(Expr::List(items));
            }
            items.push(self.expr(d + 1)?);
            if self.is_p(",") {
                self.bump();
            } else if !self.is_p("]") {
                return Err(());
            }
        }
    }

    fn object(&mut self, d: usize) -> R<Expr> {
        if matches!(self.peek(), TT::Ident(ref x) if x == "for") {
            self.skip_balanced("}")?;
            return Ok(Expr::Other("for expression".into()));
        }
        let mut items = Vec::new();
        loop {
            if self.is_p("}") {
                self.bump();
                return Ok(Expr::Obj(items));
            }
            let k = self.expr(d + 1)?;
            if self.is_p("=") || self.is_p(":") {
                self.bump();
            } else {
                return Err(());
            }
            let v = self.expr(d + 1)?;
            items.push((k, v));
            if self.is_p(",") {
                self.bump();
            }
        }
    }
}

fn push_step(p: E, step: Step) -> E {
    let line = p.line;
    match p.e {
        Expr::Ref(r, mut steps) => {
            steps.push(step);
            E {
                e: Expr::Ref(r, steps),
                line,
            }
        }
        other => match step {
            Step::Index(i) => E {
                e: Expr::Index(Box::new(E { e: other, line }), Box::new(i)),
                line,
            },
            Step::Attr(a) => E {
                e: Expr::Index(
                    Box::new(E { e: other, line }),
                    Box::new(E {
                        e: Expr::Tmpl(vec![TPart::Lit(a)]),
                        line,
                    }),
                ),
                line,
            },
            Step::Splat => E {
                e: Expr::Other("splat".into()),
                line,
            },
        },
    }
}

/// Parses a whole .tf / .tfvars file.
pub fn parse(src: &[u8]) -> Body {
    let toks = lex(src);
    let mut p = Ps {
        t: toks,
        i: 0,
        nest: 0,
    };
    p.body(0, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_blocks_attrs_and_exprs() {
        let src = br#"
# comment mentioning RSA_2048
resource "aws_kms_key" "k" {
  customer_master_key_spec = var.spec // trailing
  count = var.on ? 1 : 0
  tags = { a = "x", "b" = 2 }
  list = [1, "two",
    three]
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
  pem = <<-EOT
    -----BEGIN CERTIFICATE-----
    ${local.x}
    EOT
  s = "a-${var.b}-c"
  f = lookup(var.m, "k", "d")
}
"#;
        let b = parse(src);
        assert_eq!(b.blocks.len(), 1);
        let r = &b.blocks[0];
        assert_eq!(r.labels, vec!["aws_kms_key", "k"]);
        assert_eq!(r.line, 3);
        let a = r.body.attr("customer_master_key_spec").unwrap();
        assert_eq!(a.line, 4);
        assert!(matches!(&a.expr.e, Expr::Ref(n, s) if n == "var" && s.len() == 1));
        assert!(matches!(
            r.body.attr("count").unwrap().expr.e,
            Expr::Cond(..)
        ));
        assert!(matches!(&r.body.attr("list").unwrap().expr.e, Expr::List(l) if l.len() == 3));
        assert_eq!(
            r.body.blocks[0]
                .body
                .attr("minimum_protocol_version")
                .unwrap()
                .line,
            10
        );
        assert!(matches!(&r.body.attr("pem").unwrap().expr.e, Expr::Tmpl(p) if p.len() == 3));
        assert!(matches!(r.body.attr("f").unwrap().expr.e, Expr::Call(..)));
        assert_eq!(r.body.attr("s").unwrap().line, 16);
    }

    #[test]
    fn malformed_does_not_panic() {
        for s in [
            "resource \"a\" {",
            "x = ",
            "x = [1,",
            "\"${",
            "<<EOT\nabc",
            "a { b = (1 }",
            "}}}",
            "x = \"\\u12",
            "a = b.",
            "a = {for x in y: x => 1",
            "/* open",
            "a = c ? d",
        ] {
            let _ = parse(s.as_bytes());
        }
        let _ = parse("x = ".to_string().clone().add_parens(5000).as_bytes());
        let _ = parse(format!("a = {}", "\"${".repeat(3000)).as_bytes());
        let _ = parse("a {".repeat(3000).as_bytes());
    }

    trait AddParens {
        fn add_parens(self, n: usize) -> String;
    }
    impl AddParens for String {
        fn add_parens(self, n: usize) -> String {
            format!("{}{}1{}", self, "(".repeat(n), ")".repeat(n))
        }
    }
}
