//! Azure Bicep: params with defaults, .bicepparam overrides, vars, resources (also nested
//! child resources and `if` conditions), local module calls with literal params. Resources come
//! out ARM-shaped (type lower case without api version, body with `properties`).

use super::hcl::{Expr, Step, TPart, E};
use super::model::{Fe, Node, Origin, Res, Val, MAX_DEPTH};
use super::tf::join_rel;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

#[derive(Debug, Clone, PartialEq)]
enum T {
    Id(String),
    Num(String),
    Str(Vec<SP>),
    P(&'static str),
    NL,
    Eof,
}

#[derive(Debug, Clone, PartialEq)]
enum SP {
    Lit(String),
    Interp(Vec<(T, u32)>),
}

const PUNCT: &[&str] = &[
    "??", "==", "!=", "<=", ">=", "&&", "||", "=~", "!~", "?.", "=", "{", "}", "[", "]", "(", ")",
    ",", ".", ":", "?", "!", "+", "-", "*", "/", "%", "<", ">", "@",
];

struct Lx<'a> {
    b: &'a [u8],
    i: usize,
    line: u32,
    depth: usize,
}

impl Lx<'_> {
    fn next(&mut self) -> (T, u32) {
        loop {
            while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r') {
                self.i += 1;
            }
            if self.b[self.i.min(self.b.len())..].starts_with(b"//") {
                while self.i < self.b.len() && self.b[self.i] != b'\n' {
                    self.i += 1;
                }
                continue;
            }
            if self.b[self.i.min(self.b.len())..].starts_with(b"/*") {
                self.i += 2;
                while self.i < self.b.len() && !self.b[self.i..].starts_with(b"*/") {
                    if self.b[self.i] == b'\n' {
                        self.line += 1;
                    }
                    self.i += 1;
                }
                self.i = (self.i + 2).min(self.b.len());
                continue;
            }
            break;
        }
        let line = self.line;
        let Some(&c) = self.b.get(self.i) else {
            return (T::Eof, line);
        };
        if c == b'\n' {
            self.i += 1;
            self.line += 1;
            return (T::NL, line);
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let st = self.i;
            while self.i < self.b.len()
                && (self.b[self.i].is_ascii_alphanumeric()
                    || self.b[self.i] == b'_'
                    || self.b[self.i] == b'$')
            {
                self.i += 1;
            }
            return (
                T::Id(String::from_utf8_lossy(&self.b[st..self.i]).into_owned()),
                line,
            );
        }
        if c.is_ascii_digit() {
            let st = self.i;
            while self.i < self.b.len()
                && (self.b[self.i].is_ascii_digit() || self.b[self.i] == b'.')
            {
                self.i += 1;
            }
            return (
                T::Num(String::from_utf8_lossy(&self.b[st..self.i]).into_owned()),
                line,
            );
        }
        if self.b[self.i..].starts_with(b"'''") {
            self.i += 3;
            let st = self.i;
            while self.i < self.b.len() && !self.b[self.i..].starts_with(b"'''") {
                if self.b[self.i] == b'\n' {
                    self.line += 1;
                }
                self.i += 1;
            }
            let s = String::from_utf8_lossy(&self.b[st..self.i]).into_owned();
            self.i = (self.i + 3).min(self.b.len());
            return (T::Str(vec![SP::Lit(s)]), line);
        }
        if c == b'\'' {
            self.i += 1;
            let mut parts = Vec::new();
            let mut lit = Vec::new();
            while let Some(&d) = self.b.get(self.i) {
                if d == b'\'' {
                    self.i += 1;
                    break;
                }
                if d == b'\n' {
                    break;
                }
                if d == b'\\' {
                    let e = self.b.get(self.i + 1).copied().unwrap_or(b'\\');
                    self.i += 2;
                    lit.push(match e {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        x => x,
                    });
                    continue;
                }
                if d == b'$' && self.b.get(self.i + 1) == Some(&b'{') {
                    if !lit.is_empty() {
                        parts.push(SP::Lit(String::from_utf8_lossy(&lit).into_owned()));
                        lit.clear();
                    }
                    self.i += 2;
                    self.depth += 1;
                    if self.depth > MAX_DEPTH {
                        self.i = self.b.len();
                        break;
                    }
                    let mut toks = Vec::new();
                    let mut depth = 0;
                    loop {
                        let t = self.next();
                        match t.0 {
                            T::Eof => break,
                            T::P("{") => depth += 1,
                            T::P("}") if depth == 0 => break,
                            T::P("}") => depth -= 1,
                            _ => {}
                        }
                        toks.push(t);
                    }
                    self.depth -= 1;
                    parts.push(SP::Interp(toks));
                    continue;
                }
                lit.push(d);
                self.i += 1;
            }
            if !lit.is_empty() || parts.is_empty() {
                parts.push(SP::Lit(String::from_utf8_lossy(&lit).into_owned()));
            }
            return (T::Str(parts), line);
        }
        for p in PUNCT {
            if self.b[self.i..].starts_with(p.as_bytes()) {
                self.i += p.len();
                return (T::P(p), line);
            }
        }
        self.i += 1;
        (T::P("?unknown"), line)
    }
}

fn lex(b: &[u8]) -> Vec<(T, u32)> {
    let mut lx = Lx {
        b,
        i: 0,
        line: 1,
        depth: 0,
    };
    let mut v = Vec::new();
    loop {
        let t = lx.next();
        let end = t.0 == T::Eof;
        v.push(t);
        if end {
            break;
        }
    }
    v
}

#[derive(Debug, Clone)]
pub struct BRes {
    sym: String,
    typ: String,
    line: u32,
    body: E,
    cond: Option<E>,
}

#[derive(Debug, Default)]
pub struct BFile {
    params: Vec<(String, u32, Option<E>)>,
    vars: Vec<(String, E)>,
    res: Vec<BRes>,
    modules: Vec<(String, String, E, Option<E>)>,
    /// .bicepparam: using target + param values
    using: Option<String>,
    param_values: Vec<(String, E)>,
}

struct Ps {
    t: Vec<(T, u32)>,
    i: usize,
    nest: usize,
    parents: Vec<String>,
    nested: Vec<BRes>,
}

type R<X> = Result<X, ()>;

impl Ps {
    fn raw(&self) -> &T {
        self.t.get(self.i).map(|x| &x.0).unwrap_or(&T::Eof)
    }
    fn line(&self) -> u32 {
        self.t
            .get(self.i)
            .or(self.t.last())
            .map(|x| x.1)
            .unwrap_or(1)
    }
    fn skip_nl(&mut self) {
        while self.raw() == &T::NL {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> T {
        if self.nest > 0 {
            self.skip_nl();
        }
        self.raw().clone()
    }
    fn bump(&mut self) -> T {
        let t = self.peek();
        if self.i < self.t.len() {
            self.i += 1;
        }
        t
    }
    fn is_p(&mut self, p: &str) -> bool {
        matches!(self.peek(), T::P(x) if x == p)
    }
    fn skip_to_eol(&mut self) {
        let mut d = 0i64;
        while self.i < self.t.len() {
            match &self.t[self.i].0 {
                T::Eof => return,
                T::NL if d <= 0 => return,
                T::P("{") | T::P("[") | T::P("(") => d += 1,
                T::P("}") | T::P("]") | T::P(")") => d -= 1,
                _ => {}
            }
            self.i += 1;
        }
    }

    fn file(&mut self) -> BFile {
        let mut f = BFile::default();
        loop {
            self.skip_nl();
            let line = self.line();
            let start = self.i;
            match self.raw().clone() {
                T::Eof => break,
                T::P("@") => {
                    // decorator: @name(...) possibly over several lines
                    self.i += 1;
                    let _ = self.bump();
                    while self.raw() == &T::P(".") {
                        self.i += 1;
                        let _ = self.bump();
                    }
                    if self.raw() == &T::P("(") {
                        self.nest += 1;
                        let _ = self.skip_balanced();
                        self.nest -= 1;
                    }
                }
                T::Id(k) if k == "param" => {
                    self.i += 1;
                    let name = match self.bump() {
                        T::Id(n) => n,
                        _ => {
                            self.skip_to_eol();
                            continue;
                        }
                    };
                    // type, then optional "= default"
                    let mut def = None;
                    let mut d = 0i64;
                    while self.i < self.t.len() {
                        match self.raw().clone() {
                            T::Eof => break,
                            T::NL if d <= 0 => break,
                            T::P("=") if d <= 0 => {
                                self.i += 1;
                                def = self.expr(0).ok();
                                break;
                            }
                            T::P("{") | T::P("[") | T::P("(") | T::P("<") => d += 1,
                            T::P("}") | T::P("]") | T::P(")") | T::P(">") => d -= 1,
                            _ => {}
                        }
                        self.i += 1;
                    }
                    f.params.push((name.clone(), line, def.clone()));
                    if let Some(e) = def {
                        f.param_values.push((name, e));
                    }
                }
                T::Id(k) if k == "var" => {
                    self.i += 1;
                    let name = match self.bump() {
                        T::Id(n) => n,
                        _ => {
                            self.skip_to_eol();
                            continue;
                        }
                    };
                    if self.raw() == &T::P(":") {
                        // typed var
                        while !matches!(self.raw(), T::P("=") | T::NL | T::Eof) {
                            self.i += 1;
                        }
                    }
                    if self.raw() == &T::P("=") {
                        self.i += 1;
                        if let Ok(e) = self.expr(0) {
                            f.vars.push((name, e));
                        }
                    }
                }
                T::Id(k) if k == "using" => {
                    self.i += 1;
                    if let T::Str(p) = self.bump() {
                        f.using = Some(lit_of(&p));
                    }
                }
                T::Id(k) if k == "resource" => {
                    self.i += 1;
                    if let Some(r) = self.resource(line) {
                        f.res.push(r);
                    }
                    f.res.append(&mut self.nested);
                }
                T::Id(k) if k == "module" => {
                    self.i += 1;
                    let sym = match self.bump() {
                        T::Id(n) => n,
                        _ => {
                            self.skip_to_eol();
                            continue;
                        }
                    };
                    let path = match self.bump() {
                        T::Str(p) => lit_of(&p),
                        _ => {
                            self.skip_to_eol();
                            continue;
                        }
                    };
                    if self.bump() != T::P("=") {
                        self.skip_to_eol();
                        continue;
                    }
                    let cond = self.cond();
                    if let Ok(body) = self.expr(0) {
                        f.modules.push((sym, path, body, cond));
                    }
                }
                _ => {}
            }
            if self.i == start {
                self.i += 1;
            }
            self.skip_to_eol();
        }
        f
    }

    fn cond(&mut self) -> Option<E> {
        if matches!(self.raw(), T::Id(x) if x == "if") {
            self.i += 1;
            return self.expr(0).ok();
        }
        None
    }

    fn resource(&mut self, line: u32) -> Option<BRes> {
        let sym = match self.bump() {
            T::Id(n) => n,
            _ => {
                self.skip_to_eol();
                return None;
            }
        };
        let typ = match self.bump() {
            T::Str(p) => lit_of(&p),
            _ => {
                self.skip_to_eol();
                return None;
            }
        };
        if matches!(self.raw(), T::Id(x) if x == "existing") {
            self.skip_to_eol();
            return None;
        }
        if self.bump() != T::P("=") {
            self.skip_to_eol();
            return None;
        }
        let cond = self.cond();
        let base = typ.split('@').next().unwrap_or(&typ).to_ascii_lowercase();
        let full = match self.parents.last() {
            Some(p) if !base.contains('/') || !base.starts_with("microsoft.") => {
                format!("{p}/{base}")
            }
            _ => base,
        };
        if self.parents.len() > 16 {
            return None;
        }
        self.parents.push(full.clone());
        let body = self.expr(0).ok();
        self.parents.pop();
        Some(BRes {
            sym,
            typ: full,
            line,
            body: body?,
            cond,
        })
    }

    fn skip_balanced(&mut self) -> R<()> {
        let mut d = 0usize;
        loop {
            match self.bump() {
                T::Eof => return Err(()),
                T::P("(") | T::P("[") | T::P("{") => d += 1,
                T::P(")") | T::P("]") | T::P("}") => {
                    if d <= 1 {
                        return Ok(());
                    }
                    d -= 1;
                }
                _ => {}
            }
        }
    }

    fn expr(&mut self, d: usize) -> R<E> {
        if d > MAX_DEPTH {
            return Err(());
        }
        let c = self.bin(d, 0)?;
        if self.is_p("?") {
            self.bump();
            let a = self.expr(d + 1)?;
            if !self.is_p(":") {
                return Err(());
            }
            self.bump();
            let b = self.expr(d + 1)?;
            let line = c.line;
            return Ok(E {
                e: Expr::Cond(Box::new(c), Box::new(a), Box::new(b)),
                line,
            });
        }
        Ok(c)
    }

    fn bin(&mut self, d: usize, lvl: usize) -> R<E> {
        const LV: &[&[&str]] = &[
            &["??"],
            &["||"],
            &["&&"],
            &["==", "!=", "=~", "!~"],
            &["<", ">", "<=", ">="],
            &["+", "-"],
            &["*", "/", "%"],
        ];
        if lvl >= LV.len() {
            return self.unary(d);
        }
        let mut l = self.bin(d + 1, lvl + 1)?;
        loop {
            let op = match self.peek() {
                T::P(p) if LV[lvl].contains(&p) => p,
                _ => break,
            };
            self.bump();
            let r = self.bin(d + 1, lvl + 1)?;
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
        let mut p = self.primary(d)?;
        loop {
            if self.nest == 0 && self.raw() == &T::NL {
                return Ok(p);
            }
            if self.is_p(".") || self.is_p("?.") {
                self.bump();
                let name = match self.bump() {
                    T::Id(n) => n,
                    _ => return Err(()),
                };
                if self.raw() == &T::P("(") {
                    // method call on a value: not evaluated
                    self.nest += 1;
                    let r = self.skip_balanced();
                    self.nest -= 1;
                    r?;
                    p = E {
                        e: Expr::Other(format!("{name}()")),
                        line: p.line,
                    };
                    continue;
                }
                p = step(p, Step::Attr(name));
            } else if self.is_p("[") {
                self.bump();
                self.nest += 1;
                let r = self.expr(d + 1);
                let c = self.is_p("]");
                if c {
                    self.bump();
                }
                self.nest -= 1;
                let ix = r?;
                if !c {
                    return Err(());
                }
                p = step(p, Step::Index(ix));
            } else if self.raw() == &T::P("!")
                && self
                    .t
                    .get(self.i + 1)
                    .is_some_and(|x| !matches!(x.0, T::P("=")))
            {
                self.i += 1; // non-null assertion
            } else {
                return Ok(p);
            }
        }
    }

    fn primary(&mut self, d: usize) -> R<E> {
        let line = self.line();
        match self.bump() {
            T::Num(n) => Ok(E {
                e: Expr::Num(n),
                line,
            }),
            T::Str(parts) => {
                let mut out = Vec::new();
                for p in parts {
                    match p {
                        SP::Lit(s) => out.push(TPart::Lit(s)),
                        SP::Interp(mut toks) => {
                            toks.push((T::Eof, line));
                            let mut sub = Ps {
                                t: toks,
                                i: 0,
                                nest: 1,
                                parents: Vec::new(),
                                nested: Vec::new(),
                            };
                            out.push(TPart::E(sub.expr(d + 1)?));
                        }
                    }
                }
                Ok(E {
                    e: Expr::Tmpl(out),
                    line,
                })
            }
            T::Id(n) => match n.as_str() {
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
                    if self.raw() == &T::P("(") {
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
            T::P("(") => {
                self.nest += 1;
                let r = self.expr(d + 1);
                let ok = self.is_p(")");
                if ok {
                    self.bump();
                }
                self.nest -= 1;
                if !ok {
                    return Err(());
                }
                r
            }
            T::P("[") => {
                let saved = self.nest;
                self.nest = 0;
                let r = self.array(d, line);
                self.nest = saved;
                r
            }
            T::P("{") => {
                let saved = self.nest;
                self.nest = 0;
                let r = self.object(d, line);
                self.nest = saved;
                r
            }
            _ => Err(()),
        }
    }

    fn array(&mut self, d: usize, line: u32) -> R<E> {
        self.skip_nl();
        if matches!(self.raw(), T::Id(x) if x == "for") {
            // [for x in y: body] -> body evaluated once, loop variable unresolved
            while !matches!(self.raw(), T::P(":") | T::Eof) {
                if matches!(self.raw(), T::P("(") | T::P("[") | T::P("{")) {
                    self.nest += 1;
                    let _ = self.skip_balanced();
                    self.nest -= 1;
                    continue;
                }
                self.i += 1;
            }
            self.i += 1;
            self.skip_nl();
            let body = self.expr(d + 1)?;
            self.skip_nl();
            if self.raw() == &T::P("]") {
                self.i += 1;
            }
            return Ok(body);
        }
        let mut items = Vec::new();
        loop {
            self.skip_nl();
            match self.raw() {
                T::P("]") => {
                    self.i += 1;
                    return Ok(E {
                        e: Expr::List(items),
                        line,
                    });
                }
                T::P(",") => {
                    self.i += 1;
                    continue;
                }
                T::Eof => return Err(()),
                _ => {}
            }
            items.push(self.expr(d + 1)?);
        }
    }

    fn object(&mut self, d: usize, line: u32) -> R<E> {
        let mut items = Vec::new();
        loop {
            self.skip_nl();
            let kl = self.line();
            match self.raw().clone() {
                T::P("}") => {
                    self.i += 1;
                    return Ok(E {
                        e: Expr::Obj(items),
                        line,
                    });
                }
                T::P(",") => {
                    self.i += 1;
                    continue;
                }
                T::P("@") => {
                    self.i += 1;
                    let _ = self.bump();
                    if self.raw() == &T::P("(") {
                        self.nest += 1;
                        let _ = self.skip_balanced();
                        self.nest -= 1;
                    }
                    continue;
                }
                T::Eof => return Err(()),
                T::Id(k)
                    if k == "resource"
                        && matches!(self.t.get(self.i + 1).map(|x| &x.0), Some(T::Id(_))) =>
                {
                    self.i += 1;
                    if let Some(r) = self.resource(kl) {
                        self.nested.push(r);
                    }
                    continue;
                }
                T::Id(k) => {
                    self.i += 1;
                    if self.raw() != &T::P(":") {
                        return Err(());
                    }
                    self.i += 1;
                    let v = self.expr(d + 1)?;
                    items.push((
                        E {
                            e: Expr::Tmpl(vec![TPart::Lit(k)]),
                            line: kl,
                        },
                        v,
                    ));
                }
                T::Str(p) => {
                    self.i += 1;
                    if self.raw() != &T::P(":") {
                        return Err(());
                    }
                    self.i += 1;
                    let v = self.expr(d + 1)?;
                    items.push((
                        E {
                            e: Expr::Tmpl(vec![TPart::Lit(lit_of(&p))]),
                            line: kl,
                        },
                        v,
                    ));
                }
                _ => return Err(()),
            }
        }
    }
}

fn step(p: E, s: Step) -> E {
    let line = p.line;
    match p.e {
        Expr::Ref(r, mut st) => {
            st.push(s);
            E {
                e: Expr::Ref(r, st),
                line,
            }
        }
        other => E {
            e: Expr::Other(
                format!("member access on {other:?}")
                    .chars()
                    .take(60)
                    .collect(),
            ),
            line,
        },
    }
}

fn lit_of(p: &[SP]) -> String {
    p.iter()
        .map(|x| if let SP::Lit(s) = x { s.as_str() } else { "" })
        .collect()
}

pub fn parse(src: &[u8]) -> BFile {
    let mut p = Ps {
        t: lex(src),
        i: 0,
        nest: 0,
        parents: Vec::new(),
        nested: Vec::new(),
    };
    p.file()
}

struct Env<'a> {
    f: &'a BFile,
    file: Rc<str>,
    params: HashMap<String, Node>,
    cache: RefCell<HashMap<String, Node>>,
    stack: RefCell<Vec<String>>,
}

impl Env<'_> {
    fn n(&self, v: Val, line: u32, kind: &'static str) -> Node {
        Node::new(v, Origin::new(&self.file, line, kind))
    }

    fn eval(&self, e: &E, kind: &'static str, d: usize) -> Node {
        if d > MAX_DEPTH {
            return self.n(Val::Unres("expression too deep".into()), e.line, kind);
        }
        match &e.e {
            Expr::Null => self.n(Val::Null, e.line, kind),
            Expr::Bool(b) => self.n(Val::Bool(*b), e.line, kind),
            Expr::Num(x) => self.n(Val::Num(x.clone()), e.line, kind),
            Expr::Tmpl(parts) => {
                if let [TPart::E(x)] = parts.as_slice() {
                    return self.eval(x, kind, d + 1);
                }
                let mut s = String::new();
                for p in parts {
                    match p {
                        TPart::Lit(l) => s.push_str(l),
                        TPart::E(x) => match self.eval(x, kind, d + 1).text() {
                            Some(t) => s.push_str(&t),
                            None => {
                                return self.n(
                                    Val::Unres("interpolation with unresolved part".into()),
                                    e.line,
                                    kind,
                                )
                            }
                        },
                    }
                }
                self.n(Val::Str(s), e.line, kind)
            }
            Expr::Ref(name, steps) => {
                let base = if let Some(p) = self.params.get(name) {
                    Some(p.clone())
                } else {
                    self.var(name, d)
                };
                let Some(mut cur) = base else {
                    return self.n(
                        Val::Unres(format!("{name} (not a param or var)")),
                        e.line,
                        kind,
                    );
                };
                for s in steps {
                    let next = match s {
                        Step::Attr(a) => cur.get(a).cloned(),
                        Step::Index(ix) => {
                            let k = self.eval(ix, kind, d + 1);
                            match (&cur.v, k.text()) {
                                (Val::Map(_), Some(t)) => cur.get(&t).cloned(),
                                (Val::List(l), Some(t)) => {
                                    t.parse::<usize>().ok().and_then(|i| l.get(i).cloned())
                                }
                                _ => None,
                            }
                        }
                        Step::Splat => None,
                    };
                    match next {
                        Some(x) => cur = x,
                        None => {
                            return self.n(
                                Val::Unres(format!("{name}: member not found")),
                                e.line,
                                kind,
                            )
                        }
                    }
                }
                cur
            }
            Expr::List(items) => self.n(
                Val::List(items.iter().map(|x| self.eval(x, kind, d + 1)).collect()),
                e.line,
                kind,
            ),
            Expr::Obj(items) => {
                let mut m = Vec::new();
                for (k, v) in items {
                    if let Some(key) = self.eval(k, kind, d + 1).text() {
                        m.push((key, self.eval(v, kind, d + 1)));
                    }
                }
                self.n(Val::Map(m), e.line, kind)
            }
            Expr::Cond(c, a, b) => match self.eval(c, kind, d + 1).v {
                Val::Bool(true) => self.eval(a, kind, d + 1),
                Val::Bool(false) => self.eval(b, kind, d + 1),
                _ => self.n(Val::Unres("condition not resolvable".into()), e.line, kind),
            },
            Expr::Bin(op, a, b) => {
                let x = self.eval(a, kind, d + 1);
                if *op == "??" {
                    return if matches!(x.v, Val::Null) {
                        self.eval(b, kind, d + 1)
                    } else {
                        x
                    };
                }
                let y = self.eval(b, kind, d + 1);
                match (*op, x.text(), y.text()) {
                    ("==", Some(p), Some(q)) => self.n(Val::Bool(p == q), e.line, kind),
                    ("!=", Some(p), Some(q)) => self.n(Val::Bool(p != q), e.line, kind),
                    ("=~", Some(p), Some(q)) => {
                        self.n(Val::Bool(p.eq_ignore_ascii_case(&q)), e.line, kind)
                    }
                    ("&&", _, _) | ("||", _, _) => match (&x.v, &y.v) {
                        (Val::Bool(p), Val::Bool(q)) => self.n(
                            Val::Bool(if *op == "&&" { *p && *q } else { *p || *q }),
                            e.line,
                            kind,
                        ),
                        _ => self.n(
                            Val::Unres("boolean operator on unresolved value".into()),
                            e.line,
                            kind,
                        ),
                    },
                    _ => self.n(
                        Val::Unres(format!("operator {op} not evaluated")),
                        e.line,
                        kind,
                    ),
                }
            }
            Expr::Not(x) => match self.eval(x, kind, d + 1).v {
                Val::Bool(b) => self.n(Val::Bool(!b), e.line, kind),
                _ => self.n(
                    Val::Unres("negation of unresolved value".into()),
                    e.line,
                    kind,
                ),
            },
            Expr::Call(name, args) => {
                let lname = name.to_ascii_lowercase();
                match (
                    lname.as_str(),
                    args.first().map(|a| self.eval(a, kind, d + 1).text()),
                ) {
                    ("tolower", Some(Some(t))) => self.n(Val::Str(t.to_lowercase()), e.line, kind),
                    ("toupper", Some(Some(t))) => self.n(Val::Str(t.to_uppercase()), e.line, kind),
                    ("string", Some(Some(t))) => self.n(Val::Str(t), e.line, kind),
                    _ => self.n(
                        Val::Unres(format!("function {name}() not evaluated")),
                        e.line,
                        kind,
                    ),
                }
            }
            Expr::Neg(_) | Expr::Index(..) | Expr::Other(_) => {
                self.n(Val::Unres("expression not evaluated".into()), e.line, kind)
            }
        }
    }

    fn var(&self, name: &str, d: usize) -> Option<Node> {
        if let Some(v) = self.cache.borrow().get(name) {
            return Some(v.clone());
        }
        let (_, e) = self.f.vars.iter().find(|(n, _)| n == name)?;
        if self.stack.borrow().iter().any(|x| x == name) || d > MAX_DEPTH {
            return None;
        }
        self.stack.borrow_mut().push(name.to_string());
        let v = self.eval(e, "variable", d + 1);
        self.stack.borrow_mut().pop();
        self.cache.borrow_mut().insert(name.to_string(), v.clone());
        Some(v)
    }
}

/// files: rel path -> parsed .bicep / .bicepparam
pub fn resources(files: &BTreeMap<String, BFile>) -> Vec<Res> {
    // .bicepparam overrides for their `using` target
    let mut overrides: HashMap<String, HashMap<String, Node>> = HashMap::new();
    for (rel, f) in files.iter().filter(|(r, _)| r.ends_with(".bicepparam")) {
        let Some(u) = &f.using else { continue };
        let dir = rel.rfind('/').map(|i| &rel[..i]).unwrap_or("");
        let Some(target) = join_rel(dir, u) else {
            continue;
        };
        let file: Rc<str> = Rc::from(rel.as_str());
        let env = Env {
            f,
            file,
            params: HashMap::new(),
            cache: RefCell::new(HashMap::new()),
            stack: RefCell::new(Vec::new()),
        };
        let m = overrides.entry(target).or_default();
        for (name, e) in &f.param_values {
            m.insert(name.clone(), env.eval(e, "override", 0));
        }
    }
    let mut called = HashSet::new();
    for (rel, f) in files.iter().filter(|(r, _)| r.ends_with(".bicep")) {
        let dir = rel.rfind('/').map(|i| &rel[..i]).unwrap_or("");
        for (_, path, _, _) in &f.modules {
            if let Some(t) = join_rel(dir, path) {
                called.insert(t);
            }
        }
    }
    let mut out = Vec::new();
    for rel in files
        .keys()
        .filter(|r| r.ends_with(".bicep") && !called.contains(*r))
    {
        let given = overrides.get(rel).cloned().unwrap_or_default();
        one(files, rel, given, "", &mut out, &mut Vec::new());
    }
    out
}

fn one(
    files: &BTreeMap<String, BFile>,
    rel: &str,
    given: HashMap<String, Node>,
    prefix: &str,
    out: &mut Vec<Res>,
    stack: &mut Vec<String>,
) {
    let Some(f) = files.get(rel) else { return };
    if stack.len() > 8 || stack.iter().any(|s| s == rel) || out.len() > 100_000 {
        return;
    }
    stack.push(rel.to_string());
    let file: Rc<str> = Rc::from(rel);
    let mut params = HashMap::new();
    let tmp = Env {
        f,
        file: file.clone(),
        params: HashMap::new(),
        cache: RefCell::new(HashMap::new()),
        stack: RefCell::new(Vec::new()),
    };
    for (name, line, def) in &f.params {
        let v = match (given.get(name), def) {
            (Some(g), _) => g.clone(),
            (None, Some(e)) => tmp.eval(e, "variable", 0),
            (None, None) => Node::new(
                Val::Unres(format!(
                    "param {name} has no default and no value in the files"
                )),
                Origin::new(&file, *line, "variable"),
            ),
        };
        params.insert(name.clone(), v);
    }
    let env = Env {
        f,
        file: file.clone(),
        params,
        cache: RefCell::new(HashMap::new()),
        stack: RefCell::new(Vec::new()),
    };
    for r in &f.res {
        if let Some(c) = &r.cond {
            if matches!(env.eval(c, "direct", 0).v, Val::Bool(false)) {
                continue;
            }
        }
        let body = env.eval(&r.body, "direct", 0);
        out.push(Res {
            fe: Fe::Bicep,
            typ: r.typ.clone(),
            name: format!("{prefix}{}", r.sym),
            file: file.clone(),
            line: r.line,
            body,
        });
    }
    let dir = rel.rfind('/').map(|i| &rel[..i]).unwrap_or("");
    for (sym, path, body, cond) in &f.modules {
        if let Some(c) = cond {
            if matches!(env.eval(c, "direct", 0).v, Val::Bool(false)) {
                continue;
            }
        }
        let Some(target) = join_rel(dir, path) else {
            continue;
        };
        let b = env.eval(body, "module", 0);
        let mut inputs = HashMap::new();
        if let Some(Val::Map(m)) = b.get("params").map(|p| &p.v) {
            for (k, v) in m {
                inputs.insert(k.clone(), v.clone());
            }
        }
        one(
            files,
            &target,
            inputs,
            &format!("{prefix}{sym}."),
            out,
            stack,
        );
    }
    stack.pop();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bicep() {
        let src = b"@description('x')\nparam kty string = 'RSA'\nvar name = 'k-${kty}'\nresource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {\n  name: 'v'\n  resource key 'keys' = {\n    name: name\n    properties: {\n      kty: kty\n    }\n  }\n}\n";
        let f = parse(src);
        assert_eq!(f.res.len(), 2);
        let mut m = BTreeMap::new();
        m.insert("main.bicep".to_string(), f);
        let rs = resources(&m);
        let k = rs
            .iter()
            .find(|r| r.typ == "microsoft.keyvault/vaults/keys")
            .unwrap();
        let kty = k.body.path(&["properties", "kty"]).unwrap();
        assert_eq!(kty.str(), Some("RSA"));
        assert_eq!((kty.o.line, kty.o.kind), (2, "variable"));
        assert_eq!(k.body.get("name").unwrap().str(), Some("k-RSA"));
    }

    #[test]
    fn malformed_does_not_panic() {
        for s in [
            "resource",
            "resource x 'T' = {",
            "param",
            "param p string = ",
            "var v = [",
            "x = '${",
            "module m './a.bicep' = {params: {",
            "resource a 'b' = if (",
            "@d(",
            "'''",
        ] {
            let f = parse(s.as_bytes());
            let mut m = BTreeMap::new();
            m.insert("a.bicep".to_string(), f);
            let _ = resources(&m);
        }
        let _ = parse("{".repeat(5000).as_bytes());
        let _ = parse(format!("var x = {}", "'${".repeat(3000)).as_bytes());
    }
}
