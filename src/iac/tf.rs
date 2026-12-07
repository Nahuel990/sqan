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
                    _ => n(Val::Unres(format!(
                        "condition not resolvable ({})",
                        unres_text(&cv)
                    ))),
                }
            }
            Expr::Bin(op, a, b) => {
                let x = self.eval(a, f, kind, d + 1);
                let y = self.eval(b, f, kind, d + 1);
                match *op {
                    "==" | "!=" => match (&x.v, &y.v) {
                        (Val::Unres(_), _) | (_, Val::Unres(_)) => {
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
                    if cur.is_unres() {
                        return cur;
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
                match index(&m, &k) {
                    Some(v) => v,
                    None => ev(2).unwrap_or_else(|| n(Val::Unres("lookup() key not found".into()))),
                }
            }
            "try" | "coalesce" => {
                for a in args.iter() {
                    let v = self.eval(a, f, kind, d + 1);
                    let empty = matches!(&v.v, Val::Null | Val::Unres(_))
                        || (name == "coalesce" && v.str() == Some(""));
                    if !empty {
                        return v;
                    }
                }
                n(Val::Unres(format!("{name}() has no resolvable argument")))
            }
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
            let Some(src) = local_source(b) else { continue };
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
        out.insert(name.clone(), v);
    }
    out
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
    };
    for (dir, m) in mods {
        if called.contains(dir) {
            continue;
        }
        let tv = tfvars_of(m);
        let vars = declared_vars(m, None, Some(&tv));
        run.module(dir, vars, "", &mut Vec::new());
    }
    run.out
}
