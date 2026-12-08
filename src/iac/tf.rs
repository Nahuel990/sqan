//! Terraform: groups .tf files by directory, evaluates variables (defaults, auto-loaded
//! .tfvars), locals, simple local module calls with literal inputs, count/for_each = 0, and
//! returns the resources with every attribute value traced to where it was set.

use super::hcl::{self, Attr, Block, Body, Expr, Step, TPart, E};
use super::jsonl;
use super::model::{Fe, Node, Origin, Res, Val, MAX_DEPTH};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

const MAX_MODULE_DEPTH: usize = 8;
const MAX_INSTANCES: usize = 2000;

pub struct Module {
    pub dir: String,
    files: Vec<(Rc<str>, Body)>,
    tfvars: Vec<(Rc<str>, TfVars)>,
}

enum TfVars {
    Hcl(Body),
    Json(Node),
}

/// File reader restricted to the scan root: (path relative to the root) -> contents.
pub type Reader<'a> = &'a dyn Fn(&str) -> Option<String>;

fn dir_of(rel: &str) -> String {
    match rel.rfind('/') {
        Some(i) => rel[..i].to_string(),
        None => String::new(),
    }
}

fn base_of(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

/// Joins and normalizes a relative path; None if it leaves the scan root.
pub fn join_rel(dir: &str, p: &str) -> Option<String> {
    if p.starts_with('/') || p.contains('\\') || p.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    Some(parts.join("/"))
}

pub fn is_auto_tfvars(rel: &str) -> bool {
    let b = base_of(rel);
    b == "terraform.tfvars"
        || b == "terraform.tfvars.json"
        || b.ends_with(".auto.tfvars")
        || b.ends_with(".auto.tfvars.json")
}

/// Builds modules from (rel path, contents) of .tf and auto-loaded .tfvars files.
pub fn load(files: &[(String, Vec<u8>)]) -> BTreeMap<String, Module> {
    let mut mods: BTreeMap<String, Module> = BTreeMap::new();
    for (rel, data) in files {
        let dir = dir_of(rel);
        let file: Rc<str> = Rc::from(rel.as_str());
        let m = mods.entry(dir.clone()).or_insert_with(|| Module {
            dir,
            files: Vec::new(),
            tfvars: Vec::new(),
        });
        if rel.ends_with(".tf") {
            m.files.push((file, hcl::parse(data)));
        } else if rel.ends_with(".tfvars.json") {
            if let Ok(n) = jsonl::parse(data, &file) {
                m.tfvars.push((file, TfVars::Json(n.with_kind("override"))));
            }
        } else if rel.ends_with(".tfvars") {
            m.tfvars.push((file, TfVars::Hcl(hcl::parse(data))));
        }
    }
    mods.retain(|_, m| !m.files.is_empty());
    mods
}

fn blocks<'a>(m: &'a Module, typ: &'a str) -> impl Iterator<Item = (&'a Rc<str>, &'a Block)> + 'a {
    m.files.iter().flat_map(move |(f, b)| {
        b.blocks
            .iter()
            .filter(move |x| x.typ == typ)
            .map(move |x| (f, x))
    })
}

fn local_source(b: &Block) -> Option<String> {
    let a = b.body.attr("source")?;
    let s = lit_str(&a.expr)?;
    if s.starts_with("./") || s.starts_with("../") {
        Some(s)
    } else {
        None
    }
}

fn lit_str(e: &E) -> Option<String> {
    match &e.e {
        Expr::Tmpl(p) if p.iter().all(|x| matches!(x, TPart::Lit(_))) => Some(
            p.iter()
                .map(|x| {
                    if let TPart::Lit(s) = x {
                        s.as_str()
                    } else {
                        ""
                    }
                })
                .collect(),
        ),
        _ => None,
    }
}

struct Env<'a> {
    m: &'a Module,
    vars: HashMap<String, Node>,
    locals: HashMap<String, (Rc<str>, &'a E)>,
    local_cache: RefCell<HashMap<String, Node>>,
    local_stack: RefCell<Vec<String>>,
    tls: HashMap<String, (Rc<str>, &'a Block)>,
    read: Reader<'a>,
}

fn node(v: Val, f: &Rc<str>, line: u32, kind: &'static str) -> Node {
    Node::new(v, Origin::new(f, line, kind))
}

fn ref_text(root: &str, steps: &[Step]) -> String {
    let mut s = root.to_string();
    for st in steps {
        match st {
            Step::Attr(a) => {
                s.push('.');
                s.push_str(a);
            }
            Step::Index(e) => match lit_str(e).or_else(|| {
                if let Expr::Num(n) = &e.e {
                    Some(n.clone())
                } else {
                    None
                }
            }) {
                Some(k) => s.push_str(&format!("[{k:?}]")),
                None => s.push_str("[...]"),
            },
            Step::Splat => s.push_str("[*]"),
        }
    }
    s
}

/// Short source-like text of an expression, for reasons ("when <condition> is true").
pub fn expr_text(e: &E) -> String {
    let t = match &e.e {
        Expr::Null => "null".into(),
        Expr::Bool(b) => b.to_string(),
        Expr::Num(n) => n.clone(),
        Expr::Tmpl(p) => match lit_str(e) {
            Some(l) => format!("{l:?}"),
            None if p.len() == 1 => match &p[0] {
                TPart::E(x) => expr_text(x),
                TPart::Lit(l) => format!("{l:?}"),
            },
            None => "\"...\"".into(),
        },
        Expr::Ref(r, st) => ref_text(r, st),
        Expr::Call(n, a) => format!(
            "{n}({})",
            a.iter().map(expr_text).collect::<Vec<_>>().join(", ")
        ),
        Expr::List(i) => format!(
            "[{}]",
            i.iter().map(expr_text).collect::<Vec<_>>().join(", ")
        ),
        Expr::Obj(_) => "{...}".into(),
        Expr::Cond(c, a, b) => format!("{} ? {} : {}", expr_text(c), expr_text(a), expr_text(b)),
        Expr::Bin(op, a, b) => format!("{} {op} {}", expr_text(a), expr_text(b)),
        Expr::Not(x) => format!("!{}", expr_text(x)),
        Expr::Neg(x) => format!("-{}", expr_text(x)),
        Expr::Index(b, i) => format!("{}[{}]", expr_text(b), expr_text(i)),
        Expr::Other(o) => o.clone(),
    };
    if t.len() > 160 {
        let mut c: String = t.chars().take(157).collect();
        c.push_str("...");
        c
    } else {
        t
    }
}

/// Wraps `v` as "used only when `cond`". A value that is already conditional gets both conditions.
fn maybe(cond: String, v: Node, at: &Node) -> Node {
    let alts = match v.v {
        Val::Maybe(inner) => inner
            .into_iter()
            .map(|(c, n)| (format!("{cond} and {c}"), n))
            .collect(),
        _ => vec![(cond, v)],
    };
    Node::new(Val::Maybe(alts), at.o.clone())
}

fn scalar_text(n: &Node) -> Option<String> {
    n.text()
}

impl<'a> Env<'a> {
    fn eval(&self, e: &E, f: &Rc<str>, kind: &'static str, d: usize) -> Node {
        if d > MAX_DEPTH {
            return node(Val::Unres("expression too deep".into()), f, e.line, kind);
        }
        let n = |v: Val| node(v, f, e.line, kind);
        match &e.e {
            Expr::Null => n(Val::Null),
            Expr::Bool(b) => n(Val::Bool(*b)),
            Expr::Num(x) => n(Val::Num(x.clone())),
            Expr::Tmpl(parts) => {
                if let [TPart::E(x)] = parts.as_slice() {
                    return self.eval(x, f, kind, d + 1);
                }
                let mut s = String::new();
                for p in parts {
                    match p {
                        TPart::Lit(l) => s.push_str(l),
                        TPart::E(x) => {
                            let v = self.eval(x, f, kind, d + 1);
                            match scalar_text(&v) {
                                Some(t) => s.push_str(&t),
                                None => {
                                    if let Val::Unres(u) = &v.v {
                                        if u.starts_with("@key:") {
                                            return n(v.v.clone());
                                        }
                                    }
                                    return n(Val::Unres(format!(
                                        "template with unresolved part ({})",
                                        unres_text(&v)
                                    )));
                                }
                            }
                        }
                    }
                }
                n(Val::Str(s))
            }
            Expr::Ref(root, steps) => self.eval_ref(root, steps, e, f, kind, d),
            Expr::List(items) => n(Val::List(
                items.iter().map(|x| self.eval(x, f, kind, d + 1)).collect(),
            )),
            Expr::Obj(items) => {
                let mut m = Vec::new();
                for (k, v) in items {
                    let key = match &k.e {
                        Expr::Ref(r, s) if s.is_empty() => r.clone(),
                        _ => match scalar_text(&self.eval(k, f, kind, d + 1)) {
                            Some(t) => t,
                            None => continue,
                        },
                    };
                    m.push((key, self.eval(v, f, kind, d + 1)));
                }
                n(Val::Map(m))
            }
            Expr::Cond(c, a, b) => {
                let cv = self.eval(c, f, kind, d + 1);
                match cv.v {
                    Val::Bool(true) => self.eval(a, f, kind, d + 1),
                    Val::Bool(false) => self.eval(b, f, kind, d + 1),
                    Val::Str(ref s) if s == "true" => self.eval(a, f, kind, d + 1),
                    Val::Str(ref s) if s == "false" => self.eval(b, f, kind, d + 1),
                    _ => {
                        // condition unknown: keep each branch that resolves, with its condition
                        let ct = expr_text(c);
                        let here = n(Val::Null);
                        let mut alts = Vec::new();
                        for (br, when) in
                            [(a, format!("{ct} is true")), (b, format!("{ct} is false"))]
                        {
                            let v = self.eval(br, f, kind, d + 1);
                            match v.v {
                                Val::Unres(_) => {}
                                Val::Maybe(_) => {
                                    if let Val::Maybe(x) = maybe(when, v, &here).v {
                                        alts.extend(x)
                                    }
                                }
                                _ => alts.push((when, v)),
                            }
                        }
                        if alts.is_empty() {
                            n(Val::Unres(format!(
                                "condition not resolvable ({})",
                                unres_text(&cv)
                            )))
                        } else {
                            n(Val::Maybe(alts))
                        }
                    }
                }
            }
            Expr::Bin(op, a, b) => {
                let x = self.eval(a, f, kind, d + 1);
                let y = self.eval(b, f, kind, d + 1);
                match *op {
                    "==" | "!=" => match (&x.v, &y.v) {
                        _ if x.is_unres() || y.is_unres() => {
                            n(Val::Unres("comparison with unresolved value".into()))
                        }
                        _ => {
                            let eq = x.v == y.v
                                || (scalar_text(&x).is_some()
                                    && scalar_text(&x) == scalar_text(&y));
                            n(Val::Bool(if *op == "==" { eq } else { !eq }))
                        }
                    },
                    "&&" | "||" => match (&x.v, &y.v) {
                        (Val::Bool(p), Val::Bool(q)) => {
                            n(Val::Bool(if *op == "&&" { *p && *q } else { *p || *q }))
                        }
                        _ => n(Val::Unres("boolean operator on unresolved value".into())),
                    },
                    "<" | ">" | "<=" | ">=" => {
                        let (Some(p), Some(q)) = (
                            scalar_text(&x).and_then(|t| t.parse::<f64>().ok()),
                            scalar_text(&y).and_then(|t| t.parse::<f64>().ok()),
                        ) else {
                            return n(Val::Unres("comparison with unresolved value".into()));
                        };
                        n(Val::Bool(match *op {
                            "<" => p < q,
                            ">" => p > q,
                            "<=" => p <= q,
                            _ => p >= q,
                        }))
                    }
                    _ => n(Val::Unres(format!("arithmetic '{op}' not evaluated"))),
                }
            }
            Expr::Not(x) => match self.eval(x, f, kind, d + 1).v {
                Val::Bool(b) => n(Val::Bool(!b)),
                _ => n(Val::Unres("negation of unresolved value".into())),
            },
            Expr::Neg(x) => match self.eval(x, f, kind, d + 1).v {
                Val::Num(s) => n(Val::Num(format!("-{s}"))),
                _ => n(Val::Unres("negative of unresolved value".into())),
            },
            Expr::Index(base, idx) => {
                let b = self.eval(base, f, kind, d + 1);
                let i = self.eval(idx, f, kind, d + 1);
                index(&b, &i).unwrap_or_else(|| n(Val::Unres("index not resolvable".into())))
            }
            Expr::Call(name, args) => self.call(name, args, e, f, kind, d),
            Expr::Other(t) => n(Val::Unres(t.clone())),
        }
    }

    fn eval_ref(
        &self,
        root: &str,
        steps: &[Step],
        e: &E,
        f: &Rc<str>,
        kind: &'static str,
        d: usize,
    ) -> Node {
        let unres = |why: String| node(Val::Unres(why), f, e.line, kind);
        let text = ref_text(root, steps);
        let (first, rest) = match steps.split_first() {
            Some((Step::Attr(a), r)) => (a.as_str(), r),
            _ => return unres(text),
        };
        let base = match root {
            "var" => match self.vars.get(first) {
                Some(v) => v.clone(),
                None => return unres(format!("{text}: variable not declared")),
            },
            "local" => match self.local(first, d) {
                Some(v) => v,
                None => return unres(format!("{text}: local not resolvable")),
            },
            "path" => {
                let s = match first {
                    "module" => self.m.dir.clone(),
                    "root" | "cwd" => self.m.dir.clone(),
                    _ => return unres(text),
                };
                return node(
                    Val::Str(if s.is_empty() { ".".into() } else { s }),
                    f,
                    e.line,
                    kind,
                );
            }
            t if t.starts_with("tls_") => {
                if let (Some((tf, tb)), Some(Step::Attr(attr))) =
                    (self.tls.get(&format!("{t}.{first}")), rest.first())
                {
                    if attr.contains("key") || attr.contains("cert") {
                        return match self.tls_key_alg(t, tf, tb, d) {
                            Some(alg) => {
                                node(Val::Unres(format!("@key:{alg}:{text}")), f, e.line, kind)
                            }
                            None => unres(format!("{text}: key algorithm not resolvable")),
                        };
                    }
                }
                return unres(text);
            }
            _ => return unres(text),
        };
        let mut cur = base;
        for st in rest {
            let next = match st {
                Step::Attr(a) => cur.get(a).cloned(),
                Step::Index(ix) => {
                    let i = self.eval(ix, f, kind, d + 1);
                    index(&cur, &i)
                }
                Step::Splat => None,
            };
            match next {
                Some(nx) => cur = nx,
                None => {
                    if matches!(cur.v, Val::Unres(_)) {
                        return cur;
                    }
                    if cur.is_unres() {
                        return unres(format!("{text}: parent value is conditional"));
                    }
                    return unres(format!("{text}: not found in the value"));
                }
            }
        }
        cur
    }

    /// Algorithm of a tls_private_key, or of the key behind a tls_* certificate resource.
    fn tls_key_alg(&self, typ: &str, f: &Rc<str>, b: &Block, d: usize) -> Option<String> {
        let id = format!(
            "{typ}.{}",
            b.labels.get(1).map(String::as_str).unwrap_or("")
        );
        if d > MAX_DEPTH || self.local_stack.borrow().contains(&id) {
            return None;
        }
        let key = format!("@tls:{id}");
        if let Some(v) = self.local_cache.borrow().get(&key) {
            return v.text();
        }
        self.local_stack.borrow_mut().push(id);
        let r = self.tls_key_alg_inner(typ, f, b, d);
        self.local_stack.borrow_mut().pop();
        let cached = Node::new(
            r.clone().map(Val::Str).unwrap_or(Val::Null),
            Origin::new(f, b.line, "direct"),
        );
        self.local_cache.borrow_mut().insert(key, cached);
        r
    }

    fn tls_key_alg_inner(&self, typ: &str, f: &Rc<str>, b: &Block, d: usize) -> Option<String> {
        if typ == "tls_private_key" {
            let a = b.body.attr("algorithm")?;
            return scalar_text(&self.eval(&a.expr, f, "direct", d + 1));
        }
        let a = b
            .body
            .attr("private_key_pem")
            .or(b.body.attr("cert_request_pem"))?;
        match self.eval(&a.expr, f, "direct", d + 1).v {
            Val::Unres(u) => u
                .strip_prefix("@key:")
                .map(|r| r.split(':').next().unwrap_or("").to_string()),
            _ => None,
        }
    }

    fn local(&self, name: &str, d: usize) -> Option<Node> {
        if let Some(v) = self.local_cache.borrow().get(name) {
            return Some(v.clone());
        }
        let (f, e) = self.locals.get(name)?;
        if self.local_stack.borrow().iter().any(|x| x == name) || d > MAX_DEPTH {
            return None;
        }
        self.local_stack.borrow_mut().push(name.to_string());
        let v = self.eval(e, f, "variable", d + 1);
        self.local_stack.borrow_mut().pop();
        self.local_cache
            .borrow_mut()
            .insert(name.to_string(), v.clone());
        Some(v)
    }

    fn call(
        &self,
        name: &str,
        args: &[E],
        e: &E,
        f: &Rc<str>,
        kind: &'static str,
        d: usize,
    ) -> Node {
        let n = |v: Val| node(v, f, e.line, kind);
        let ev = |i: usize| args.get(i).map(|a| self.eval(a, f, kind, d + 1));
        match name {
            "lookup" => {
                let (Some(m), Some(k)) = (ev(0), ev(1)) else {
                    return n(Val::Unres("lookup() arguments".into()));
                };
                if m.is_unres() || k.is_unres() {
                    // the key may or may not be in the map: the default is used only when it is not
                    return match ev(2) {
                        Some(dv) if !dv.is_unres() => maybe(
                            format!("{} has no key {}", expr_text(&args[0]), expr_text(&args[1])),
                            dv,
                            &m,
                        ),
                        _ => n(Val::Unres(format!(
                            "lookup() map not resolvable ({})",
                            unres_text(&m)
                        ))),
                    };
                }
                match index(&m, &k) {
                    Some(v) => v,
                    None => ev(2).unwrap_or_else(|| n(Val::Unres("lookup() key not found".into()))),
                }
            }
            "try" | "coalesce" => {
                // an unresolvable argument may hold a value at plan time: later arguments are used
                // only when it does not, so they become conditional
                let mut unknown: Vec<String> = Vec::new();
                for a in args.iter() {
                    let v = self.eval(a, f, kind, d + 1);
                    if v.is_unres() {
                        unknown.push(expr_text(a));
                        continue;
                    }
                    let empty =
                        matches!(&v.v, Val::Null) || (name == "coalesce" && v.str() == Some(""));
                    if !empty {
                        if unknown.is_empty() {
                            return v;
                        }
                        let what = if name == "try" {
                            "fails"
                        } else {
                            "is null or empty"
                        };
                        let cond = unknown
                            .iter()
                            .map(|u| format!("{u} {what}"))
                            .collect::<Vec<_>>()
                            .join(" and ");
                        let at = n(Val::Null);
                        return maybe(cond, v, &at);
                    }
                }
                n(Val::Unres(format!("{name}() has no resolvable argument")))
            }
            "contains" => {
                let (Some(l), Some(x)) = (ev(0), ev(1)) else {
                    return n(Val::Unres("contains() arguments".into()));
                };
                match (&l.v, scalar_text(&x)) {
                    (Val::List(items), Some(t))
                        if items.iter().all(|i| scalar_text(i).is_some()) =>
                    {
                        n(Val::Bool(
                            items.iter().any(|i| scalar_text(i).as_deref() == Some(&t)),
                        ))
                    }
                    _ => n(Val::Unres("contains() of unresolved value".into())),
                }
            }
            "length" => match ev(0).map(|x| x.v) {
                Some(Val::List(l)) => n(Val::Num(l.len().to_string())),
                Some(Val::Map(m)) => n(Val::Num(m.len().to_string())),
                Some(Val::Str(s)) => n(Val::Num(s.chars().count().to_string())),
                _ => n(Val::Unres("length() of unresolved value".into())),
            },
            "upper" | "lower" | "trimspace" | "tostring" => {
                match ev(0).as_ref().and_then(scalar_text) {
                    Some(s) => n(Val::Str(match name {
                        "upper" => s.to_uppercase(),
                        "lower" => s.to_lowercase(),
                        "trimspace" => s.trim().to_string(),
                        _ => s,
                    })),
                    None => n(Val::Unres(format!("{name}() of unresolved value"))),
                }
            }
            "element" => {
                let (Some(l), Some(i)) = (ev(0), ev(1)) else {
                    return n(Val::Unres("element() arguments".into()));
                };
                index(&l, &i).unwrap_or_else(|| n(Val::Unres("element() not resolvable".into())))
            }
            "merge" => {
                let mut m: Vec<(String, Node)> = Vec::new();
                for i in 0..args.len() {
                    match ev(i).map(|x| x.v) {
                        Some(Val::Map(mm)) => {
                            for (k, v) in mm {
                                m.retain(|(x, _)| *x != k);
                                m.push((k, v));
                            }
                        }
                        _ => return n(Val::Unres("merge() of unresolved value".into())),
                    }
                }
                n(Val::Map(m))
            }
            "file" => {
                let Some(p) = ev(0).as_ref().and_then(scalar_text) else {
                    return n(Val::Unres("file() path not resolvable".into()));
                };
                let base = if p.starts_with("./") || p.starts_with("../") || !p.contains('/') {
                    self.m.dir.clone()
                } else {
                    String::new()
                };
                let rel = if p.starts_with(&format!("{}/", self.m.dir)) && !self.m.dir.is_empty() {
                    Some(p.clone())
                } else {
                    join_rel(&base, &p)
                };
                match rel.as_deref().and_then(|r| (self.read)(r)) {
                    Some(s) => n(Val::Str(s)),
                    None => n(Val::Unres(format!(
                        "file({p:?}): not readable inside the scan root"
                    ))),
                }
            }
            _ => n(Val::Unres(format!("function {name}() not evaluated"))),
        }
    }

    fn body_node(&self, body: &Body, f: &Rc<str>, kind: &'static str, line: u32, d: usize) -> Node {
        let mut m: Vec<(String, Node)> = Vec::new();
        if d > MAX_DEPTH {
            return node(Val::Map(m), f, line, kind);
        }
        for a in &body.attrs {
            m.push((a.name.clone(), self.eval(&a.expr, f, kind, d + 1)));
        }
        for b in &body.blocks {
            let (name, inner, bl) = if b.typ == "dynamic" {
                let Some(content) = b.body.blocks.iter().find(|x| x.typ == "content") else {
                    continue;
                };
                if self.disabled(&b.body, f, d) {
                    continue; // for_each resolves to an empty collection: no block
                }
                (
                    b.labels.first().cloned().unwrap_or_default(),
                    &content.body,
                    b.line,
                )
            } else {
                (b.typ.clone(), &b.body, b.line)
            };
            let bn = self.body_node(inner, f, kind, bl, d + 1);
            match m.iter_mut().find(|(k, _)| *k == name) {
                Some((
                    _,
                    Node {
                        v: Val::List(l), ..
                    },
                )) => l.push(bn),
                _ => m.push((name, node(Val::List(vec![bn]), f, bl, kind))),
            }
        }
        node(Val::Map(m), f, line, kind)
    }

    /// Kubernetes objects built in Terraform: kubernetes_manifest.manifest, and kubectl_manifest
    /// yaml_body given as yamlencode(object) or as YAML text written in the .tf file.
    fn manifests(&self, typ: &str, body: &Body, val: &Node, f: &Rc<str>) -> Vec<Node> {
        match typ {
            "kubernetes_manifest" => val
                .get("manifest")
                .filter(|m| matches!(m.v, Val::Map(_)))
                .cloned()
                .into_iter()
                .collect(),
            "kubectl_manifest" => {
                let Some(a) = body.attr("yaml_body") else {
                    return Vec::new();
                };
                if let Expr::Call(n, args) = &a.expr.e {
                    if n == "yamlencode" || n == "jsonencode" {
                        return args
                            .first()
                            .map(|x| self.eval(x, f, "direct", 0))
                            .filter(|m| matches!(m.v, Val::Map(_)))
                            .into_iter()
                            .collect();
                    }
                }
                // YAML text written in this file (heredoc or string): lines are shifted to the .tf file
                let Some(text) = lit_str(&a.expr) else {
                    return Vec::new();
                };
                super::yaml::parse(text.as_bytes(), f)
                    .into_iter()
                    .map(|d| shift_lines(d, a.expr.line))
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    /// count = 0 / for_each = {} / [] -> disabled.
    fn disabled(&self, body: &Body, f: &Rc<str>, d: usize) -> bool {
        if let Some(a) = body.attr("count") {
            let v = self.eval(&a.expr, f, "direct", d + 1);
            if scalar_text(&v).and_then(|t| t.parse::<f64>().ok()) == Some(0.0) {
                return true;
            }
        }
        if let Some(a) = body.attr("for_each") {
            match self.eval(&a.expr, f, "direct", d + 1).v {
                Val::Map(m) if m.is_empty() => return true,
                Val::List(l) if l.is_empty() => return true,
                _ => {}
            }
        }
        false
    }
}

fn shift_lines(n: Node, by: u32) -> Node {
    let v = match n.v {
        Val::List(l) => Val::List(l.into_iter().map(|x| shift_lines(x, by)).collect()),
        Val::Map(m) => Val::Map(
            m.into_iter()
                .map(|(k, x)| (k, shift_lines(x, by)))
                .collect(),
        ),
        x => x,
    };
    Node::new(
        v,
        Origin {
            line: n.o.line + by,
            ..n.o
        },
    )
}

fn unres_text(n: &Node) -> String {
    match &n.v {
        Val::Unres(u) => u.clone(),
        Val::Null => "null".into(),
        _ => "non-scalar".into(),
    }
}

fn index(base: &Node, i: &Node) -> Option<Node> {
    match (&base.v, &i.v) {
        (Val::Map(_), _) => base.get(&scalar_text(i)?).cloned(),
        (Val::List(l), Val::Num(k)) => l.get(k.parse::<usize>().ok()?).cloned(),
        _ => None,
    }
}

struct Run<'a> {
    mods: &'a BTreeMap<String, Module>,
    read: Reader<'a>,
    out: Vec<Res>,
    instances: usize,
    visited: HashSet<String>,
}

impl<'a> Run<'a> {
    fn module(
        &mut self,
        dir: &str,
        vars: HashMap<String, Node>,
        prefix: &str,
        stack: &mut Vec<String>,
    ) {
        let Some(m) = self.mods.get(dir) else { return };
        if stack.len() > MAX_MODULE_DEPTH
            || stack.iter().any(|s| s == dir)
            || self.instances > MAX_INSTANCES
        {
            return;
        }
        self.instances += 1;
        self.visited.insert(dir.to_string());
        stack.push(dir.to_string());
        let mut locals = HashMap::new();
        for (f, b) in blocks(m, "locals") {
            for a in &b.body.attrs {
                locals.insert(a.name.clone(), (f.clone(), &a.expr));
            }
        }
        let mut tls = HashMap::new();
        for (f, b) in blocks(m, "resource") {
            if b.labels.len() == 2 && b.labels[0].starts_with("tls_") {
                tls.insert(format!("{}.{}", b.labels[0], b.labels[1]), (f.clone(), b));
            }
        }
        let env = Env {
            m,
            vars,
            locals,
            local_cache: RefCell::new(HashMap::new()),
            local_stack: RefCell::new(Vec::new()),
            tls,
            read: self.read,
        };
        for (f, b) in blocks(m, "resource") {
            if b.labels.len() != 2 || env.disabled(&b.body, f, 0) {
                continue;
            }
            let body = env.body_node(&b.body, f, "direct", b.line, 0);
            let rname = format!("{prefix}{}.{}", b.labels[0], b.labels[1]);
            for doc in env.manifests(&b.labels[0], &b.body, &body, f) {
                if let Some(mut r) = super::k8s::res_of(&doc, Fe::K8s, f) {
                    r.name = format!("{rname} ({})", r.name);
                    self.out.push(r);
                }
            }
            self.out.push(Res {
                fe: Fe::Terraform,
                typ: b.labels[0].clone(),
                name: format!("{prefix}{}.{}", b.labels[0], b.labels[1]),
                file: f.clone(),
                line: b.line,
                body,
            });
        }
        for (f, b) in blocks(m, "module") {
            let Some(src) = local_source(b) else {
                // not read by sqan (registry, git, ...): its inputs are reported by value only
                if env.disabled(&b.body, f, 0) {
                    continue;
                }
                let mut inputs = Vec::new();
                for a in &b.body.attrs {
                    if matches!(
                        a.name.as_str(),
                        "source" | "version" | "count" | "for_each" | "providers" | "depends_on"
                    ) {
                        continue;
                    }
                    inputs.push((a.name.clone(), env.eval(&a.expr, f, "module", 0)));
                }
                let name = b.labels.first().cloned().unwrap_or_default();
                self.out.push(Res {
                    fe: Fe::Terraform,
                    typ: "@module_input".into(),
                    name: format!("{prefix}module.{name}"),
                    file: f.clone(),
                    line: b.line,
                    body: node(Val::Map(inputs), f, b.line, "module"),
                });
                continue;
            };
            let Some(child) = join_rel(dir, &src) else {
                continue;
            };
            if env.disabled(&b.body, f, 0) {
                continue;
            }
            let Some(cm) = self.mods.get(&child) else {
                continue;
            };
            let mut inputs = HashMap::new();
            for a in &b.body.attrs {
                if matches!(
                    a.name.as_str(),
                    "source" | "version" | "count" | "for_each" | "providers" | "depends_on"
                ) {
                    continue;
                }
                inputs.insert(a.name.clone(), env.eval(&a.expr, f, "module", 0));
            }
            let cvars = declared_vars(cm, Some(inputs), None);
            let name = b.labels.first().cloned().unwrap_or_default();
            self.module(&child, cvars, &format!("{prefix}module.{name}."), stack);
        }
        stack.pop();
    }
}

/// Variables of a module: inputs (module call) or tfvars override the declared defaults.
fn declared_vars(
    m: &Module,
    inputs: Option<HashMap<String, Node>>,
    tfvars: Option<&HashMap<String, Node>>,
) -> HashMap<String, Node> {
    let mut out = HashMap::new();
    let empty = Env {
        m,
        vars: HashMap::new(),
        locals: HashMap::new(),
        local_cache: RefCell::new(HashMap::new()),
        local_stack: RefCell::new(Vec::new()),
        tls: HashMap::new(),
        read: &|_| None,
    };
    for (f, b) in blocks(m, "variable") {
        let Some(name) = b.labels.first() else {
            continue;
        };
        let given = match (&inputs, tfvars) {
            (Some(i), _) => i.get(name).cloned(),
            (None, Some(t)) => t.get(name).cloned(),
            _ => None,
        };
        let v = match given {
            Some(v) => v,
            None => match b.body.attr("default") {
                Some(Attr { expr, .. }) => empty.eval(expr, f, "variable", 0),
                None => node(
                    Val::Unres(format!(
                        "var.{name} has no default and no value in the files"
                    )),
                    f,
                    b.line,
                    "variable",
                ),
            },
        };
        let v = match b.body.attr("type") {
            Some(t) => type_defaults(&t.expr, v, &empty, f, 0),
            None => v,
        };
        out.insert(name.clone(), v);
    }
    out
}

/// Applies `optional(type, default)` defaults of a type constraint to a value, as Terraform does
/// when it converts the value: a missing or null object attribute takes the declared default.
fn type_defaults(t: &E, v: Node, env: &Env, f: &Rc<str>, d: usize) -> Node {
    if d > MAX_DEPTH {
        return v;
    }
    let Expr::Call(kind, args) = &t.e else {
        return v;
    };
    let Some(inner) = args.first() else { return v };
    match (kind.as_str(), v.v) {
        ("object", Val::Map(mut m)) => {
            let Expr::Obj(attrs) = &inner.e else {
                return Node::new(Val::Map(m), v.o);
            };
            for (k, at) in attrs {
                let Expr::Ref(key, st) = &k.e else { continue };
                if !st.is_empty() {
                    continue;
                }
                let (atype, def) = match &at.e {
                    Expr::Call(o, oa) if o == "optional" => (oa.first(), oa.get(1)),
                    _ => (Some(at), None),
                };
                let pos = m.iter().position(|(n, _)| n == key);
                let cur = pos
                    .map(|i| m[i].1.clone())
                    .filter(|x| !matches!(x.v, Val::Null));
                let filled = match (cur, def) {
                    (Some(x), _) => Some(x),
                    (None, Some(de)) => Some(env.eval(de, f, "variable", d + 1)),
                    (None, None) => None,
                };
                let Some(x) = filled else { continue };
                let x = match atype {
                    Some(ty) => type_defaults(ty, x, env, f, d + 1),
                    None => x,
                };
                match pos {
                    Some(i) => m[i].1 = x,
                    None => m.push((key.clone(), x)),
                }
            }
            Node::new(Val::Map(m), v.o)
        }
        ("map", Val::Map(m)) => Node::new(
            Val::Map(
                m.into_iter()
                    .map(|(k, x)| (k, type_defaults(inner, x, env, f, d + 1)))
                    .collect(),
            ),
            v.o,
        ),
        ("list" | "set", Val::List(l)) => Node::new(
            Val::List(
                l.into_iter()
                    .map(|x| type_defaults(inner, x, env, f, d + 1))
                    .collect(),
            ),
            v.o,
        ),
        (_, x) => Node::new(x, v.o),
    }
}

fn tfvars_of(m: &Module) -> HashMap<String, Node> {
    let mut out = HashMap::new();
    // terraform.tfvars first, then *.auto.tfvars in lexical order (later files win)
    let mut files: Vec<&(Rc<str>, TfVars)> =
        m.tfvars.iter().filter(|(f, _)| is_auto_tfvars(f)).collect();
    files.sort_by_key(|(f, _)| (!base_of(f).starts_with("terraform.tfvars"), f.to_string()));
    let empty = Env {
        m,
        vars: HashMap::new(),
        locals: HashMap::new(),
        local_cache: RefCell::new(HashMap::new()),
        local_stack: RefCell::new(Vec::new()),
        tls: HashMap::new(),
        read: &|_| None,
    };
    for (f, tv) in files {
        match tv {
            TfVars::Hcl(b) => {
                for a in &b.attrs {
                    out.insert(a.name.clone(), empty.eval(&a.expr, f, "override", 0));
                }
            }
            TfVars::Json(n) => {
                if let Val::Map(mm) = &n.v {
                    for (k, v) in mm {
                        out.insert(k.clone(), v.clone());
                    }
                }
            }
        }
    }
    out
}

/// Evaluates every root module (a directory no other scanned directory calls as a local module).
pub fn resources(mods: &BTreeMap<String, Module>, read: Reader) -> Vec<Res> {
    let mut called: HashSet<String> = HashSet::new();
    for (dir, m) in mods {
        for (_, b) in blocks(m, "module") {
            if let Some(src) = local_source(b) {
                if let Some(c) = join_rel(dir, &src) {
                    if c != *dir {
                        called.insert(c);
                    }
                }
            }
        }
    }
    let mut run = Run {
        mods,
        read,
        out: Vec::new(),
        instances: 0,
        visited: HashSet::new(),
    };
    for (dir, m) in mods {
        if called.contains(dir) {
            continue;
        }
        let tv = tfvars_of(m);
        let vars = declared_vars(m, None, Some(&tv));
        run.module(dir, vars, "", &mut Vec::new());
    }
    // modules that are called but never instantiated (count = 0, for_each over an empty default):
    // a library's submodules. Each is read on its own, with its own variable defaults.
    for (dir, m) in mods {
        if run.visited.contains(dir) {
            continue;
        }
        let vars = declared_vars(m, None, None);
        run.module(dir, vars, "", &mut Vec::new());
    }
    run.out
}
