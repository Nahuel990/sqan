//! CloudFormation (YAML or JSON) and ARM JSON templates: resolves parameters with defaults,
//! simple intrinsic functions and conditions, and returns resources.

use super::model::{Fe, Node, Origin, Res, Val, MAX_DEPTH};
use std::collections::HashMap;
use std::rc::Rc;

pub fn is_cfn(root: &Node) -> bool {
    if root.get("AWSTemplateFormatVersion").is_some() {
        return true;
    }
    match root.get("Resources").map(|r| &r.v) {
        Some(Val::Map(m)) => m.iter().any(|(_, r)| {
            r.get("Type")
                .and_then(|t| t.str())
                .is_some_and(|t| t.starts_with("AWS::"))
        }),
        _ => false,
    }
}

struct Cfn<'a> {
    stack: std::cell::RefCell<Vec<String>>,
    memo: std::cell::RefCell<HashMap<String, Option<bool>>>,
    params: HashMap<String, Node>,
    mappings: Option<&'a Node>,
    conds: Option<&'a Node>,
}

fn unres(o: &Origin, why: String) -> Node {
    Node::new(Val::Unres(why), o.clone())
}

impl Cfn<'_> {
    fn cond(&self, name: &str, d: usize) -> Option<bool> {
        let c = self.conds?.get(name)?;
        if let Some(r) = self.memo.borrow().get(name) {
            return *r;
        }
        if self.stack.borrow().iter().any(|x| x == name) {
            return None;
        }
        self.stack.borrow_mut().push(name.to_string());
        let r = self.cond_expr(c, d + 1);
        self.stack.borrow_mut().pop();
        self.memo.borrow_mut().insert(name.to_string(), r);
        r
    }

    fn cond_expr(&self, n: &Node, d: usize) -> Option<bool> {
        if d > MAX_DEPTH {
            return None;
        }
        if let Val::Map(m) = &n.v {
            if m.len() == 1 {
                let (k, a) = &m[0];
                let args = a.items();
                return match k.as_str() {
                    "Fn::Equals" if args.len() == 2 => {
                        let x = self.resolve(&args[0], d + 1).text()?;
                        let y = self.resolve(&args[1], d + 1).text()?;
                        Some(x == y)
                    }
                    "Fn::Not" => self.cond_expr(args.first()?, d + 1).map(|b| !b),
                    "Fn::And" => args
                        .iter()
                        .map(|x| self.cond_expr(x, d + 1))
                        .collect::<Option<Vec<_>>>()
                        .map(|v| v.iter().all(|b| *b)),
                    "Fn::Or" => args
                        .iter()
                        .map(|x| self.cond_expr(x, d + 1))
                        .collect::<Option<Vec<_>>>()
                        .map(|v| v.iter().any(|b| *b)),
                    "Condition" => self.cond(a.str()?, d + 1),
                    _ => None,
                };
            }
        }
        None
    }

    fn sub(&self, tmpl: &Node, vars: Option<&Node>, d: usize) -> Node {
        let Some(s) = tmpl.str() else {
            return unres(&tmpl.o, "Fn::Sub template not a string".into());
        };
        let mut out = String::new();
        let mut rest = s;
        let mut single: Option<Node> = None;
        let whole = s.starts_with("${") && s.ends_with('}') && s.matches("${").count() == 1;
        while let Some(i) = rest.find("${") {
            out.push_str(&rest[..i]);
            let after = &rest[i + 2..];
            if let Some(stripped) = after.strip_prefix('!') {
                out.push_str("${");
                rest = stripped;
                continue;
            }
            let Some(j) = after.find('}') else {
                return unres(&tmpl.o, "Fn::Sub: unclosed ${".into());
            };
            let name = after[..j].trim();
            let v = match vars.and_then(|m| m.get(name)) {
                Some(x) => self.resolve(x, d + 1),
                None => self.reference(name, &tmpl.o),
            };
            match v.text() {
                Some(t) => out.push_str(&t),
                None => return unres(&tmpl.o, format!("Fn::Sub: ${{{name}}} not resolvable")),
            }
            if whole {
                single = Some(v);
            }
            rest = &after[j + 1..];
        }
        out.push_str(rest);
        if let Some(v) = single {
            return v;
        }
        Node::new(Val::Str(out), tmpl.o.clone())
    }

    fn reference(&self, name: &str, o: &Origin) -> Node {
        if name == "AWS::NoValue" {
            return Node::new(Val::Null, o.clone());
        }
        match self.params.get(name) {
            Some(v) => v.clone(),
            None => unres(o, format!("Ref {name} (not a parameter with a Default)")),
        }
    }

    fn resolve(&self, n: &Node, d: usize) -> Node {
        if d > MAX_DEPTH {
            return unres(&n.o, "nesting too deep".into());
        }
        match &n.v {
            Val::Map(m) if m.len() == 1 && (m[0].0 == "Ref" || m[0].0.starts_with("Fn::")) => {
                let (k, a) = &m[0];
                let args = a.items();
                match k.as_str() {
                    "Ref" => match a.str() {
                        Some(name) => self.reference(name, &n.o),
                        None => unres(&n.o, "Ref without a name".into()),
                    },
                    "Fn::Sub" => match &a.v {
                        Val::List(l) if !l.is_empty() => self.sub(&l[0], l.get(1), d),
                        _ => self.sub(a, None, d),
                    },
                    "Fn::If" if args.len() == 3 => {
                        match args[0].str().and_then(|c| self.cond(c, d)) {
                            Some(true) => self.resolve(&args[1], d + 1),
                            Some(false) => self.resolve(&args[2], d + 1),
                            None => unres(&n.o, "Fn::If condition not resolvable".into()),
                        }
                    }
                    "Fn::FindInMap" if args.len() >= 3 => {
                        let keys: Option<Vec<String>> = args[..3]
                            .iter()
                            .map(|x| self.resolve(x, d + 1).text())
                            .collect();
                        match keys.and_then(|k| {
                            self.mappings?.get(&k[0])?.get(&k[1])?.get(&k[2]).cloned()
                        }) {
                            Some(v) => v.with_kind("variable"),
                            None => unres(&n.o, "Fn::FindInMap not resolvable".into()),
                        }
                    }
                    "Fn::Join" if args.len() == 2 => {
                        let sep = args[0].text().unwrap_or_default();
                        let parts: Option<Vec<String>> = self
                            .resolve(&args[1], d + 1)
                            .items()
                            .iter()
                            .map(|x| x.text())
                            .collect();
                        match parts {
                            Some(p) => Node::new(Val::Str(p.join(&sep)), n.o.clone()),
                            None => unres(&n.o, "Fn::Join with unresolved parts".into()),
                        }
                    }
                    "Fn::Select" if args.len() == 2 => {
                        let i = self
                            .resolve(&args[0], d + 1)
                            .text()
                            .and_then(|t| t.parse::<usize>().ok());
                        let l = self.resolve(&args[1], d + 1);
                        match i.and_then(|i| l.items().get(i).cloned()) {
                            Some(v) => v,
                            None => unres(&n.o, "Fn::Select not resolvable".into()),
                        }
                    }
                    _ => unres(&n.o, format!("{k} not evaluated")),
                }
            }
            Val::Map(m) => Node::new(
                Val::Map(
                    m.iter()
                        .map(|(k, v)| (k.clone(), self.resolve(v, d + 1)))
                        .collect(),
                ),
                n.o.clone(),
            ),
            Val::List(l) => Node::new(
                Val::List(
                    l.iter()
                        .map(|v| self.resolve(v, d + 1))
                        .filter(|x| !matches!(x.v, Val::Null))
                        .collect(),
                ),
                n.o.clone(),
            ),
            _ => n.clone(),
        }
    }
}

pub fn cfn_resources(root: &Node, file: &Rc<str>) -> Vec<Res> {
    let mut params = HashMap::new();
    if let Some(Val::Map(ps)) = root.get("Parameters").map(|p| &p.v) {
        for (name, p) in ps {
            let v = match p.get("Default") {
                Some(d) => d.with_kind("variable"),
                None => Node::new(
                    Val::Unres(format!("parameter {name} has no Default")),
                    Origin {
                        kind: "variable",
                        ..p.o.clone()
                    },
                ),
            };
            params.insert(name.clone(), v);
        }
    }
    let c = Cfn {
        stack: Default::default(),
        memo: Default::default(),
        params,
        mappings: root.get("Mappings"),
        conds: root.get("Conditions"),
    };
    let mut out = Vec::new();
    let Some(Val::Map(rs)) = root.get("Resources").map(|r| &r.v) else {
        return out;
    };
    for (id, r) in rs {
        let Some(typ) = r.get("Type").and_then(|t| t.str()) else {
            continue;
        };
        if let Some(cn) = r.get("Condition").and_then(|x| x.str()) {
            if c.cond(cn, 0) == Some(false) {
                continue;
            }
        }
        let props = match r.get("Properties") {
            Some(p) => c.resolve(p, 0),
            None => Node::new(Val::Map(Vec::new()), r.o.clone()),
        };
        out.push(Res {
            fe: Fe::Cfn,
            typ: typ.to_string(),
            name: format!("Resources.{id}"),
            file: file.clone(),
            line: r.o.line,
            body: props,
        });
    }
    out
}

// ---------- ARM JSON ----------

pub fn is_arm(root: &Node) -> bool {
    let schema = root.get("$schema").and_then(|s| s.str()).unwrap_or("");
    if schema.contains("deploymentTemplate") {
        return true;
    }
    root.get("resources").is_some_and(|r| {
        r.items().iter().any(|x| {
            x.get("type")
                .and_then(|t| t.str())
                .is_some_and(|t| t.to_ascii_lowercase().starts_with("microsoft."))
        })
    })
}

struct Arm<'a> {
    stack: std::cell::RefCell<Vec<String>>,
    memo: std::cell::RefCell<HashMap<String, Node>>,
    params: HashMap<String, Node>,
    vars: Option<&'a Node>,
}

impl Arm<'_> {
    /// "[parameters('x')]" / "[variables('x')]"; other expressions are not evaluated.
    fn expr(&self, n: &Node, d: usize) -> Node {
        let Some(s) = n.str() else { return n.clone() };
        if !s.starts_with('[') || s.starts_with("[[") || !s.ends_with(']') {
            if let Some(t) = s.strip_prefix("[[") {
                return Node::new(Val::Str(format!("[{t}")), n.o.clone());
            }
            return n.clone();
        }
        let inner = s[1..s.len() - 1].trim();
        for (f, kind) in [("parameters", 0), ("variables", 1)] {
            if let Some(rest) = inner.strip_prefix(f) {
                let rest = rest.trim();
                if let Some(arg) = rest.strip_prefix("('").and_then(|r| r.strip_suffix("')")) {
                    if !arg.contains('\'') {
                        if kind == 0 {
                            return self.params.get(arg).cloned().unwrap_or_else(|| {
                                unres(&n.o, format!("parameter {arg} has no defaultValue"))
                            });
                        }
                        if d < MAX_DEPTH && !self.stack.borrow().iter().any(|x| x == arg) {
                            if let Some(r) = self.memo.borrow().get(arg) {
                                return r.clone();
                            }
                            if let Some(v) = self.vars.and_then(|vs| vs.get(arg)) {
                                self.stack.borrow_mut().push(arg.to_string());
                                let r = self.resolve(&v.with_kind("variable"), d + 1);
                                self.stack.borrow_mut().pop();
                                self.memo.borrow_mut().insert(arg.to_string(), r.clone());
                                return r;
                            }
                        }
                        return unres(&n.o, format!("variable {arg} not found"));
                    }
                }
            }
        }
        unres(&n.o, format!("ARM expression {s} not evaluated"))
    }

    fn resolve(&self, n: &Node, d: usize) -> Node {
        if d > MAX_DEPTH {
            return unres(&n.o, "nesting too deep".into());
        }
        match &n.v {
            Val::Str(_) => self.expr(n, d),
            Val::Map(m) => Node::new(
                Val::Map(
                    m.iter()
                        .filter(|(k, _)| k != "resources")
                        .map(|(k, v)| (k.clone(), self.resolve(v, d + 1)))
                        .collect(),
                ),
                n.o.clone(),
            ),
            Val::List(l) => Node::new(
                Val::List(l.iter().map(|v| self.resolve(v, d + 1)).collect()),
                n.o.clone(),
            ),
            _ => n.clone(),
        }
    }

    fn walk(
        &self,
        list: &Node,
        parent: Option<&str>,
        file: &Rc<str>,
        out: &mut Vec<Res>,
        d: usize,
    ) {
        if d > 16 {
            return;
        }
        let items: Vec<&Node> = match &list.v {
            Val::List(l) => l.iter().collect(),
            Val::Map(m) => m.iter().map(|(_, v)| v).collect(), // languageVersion 2.0 symbolic names
            _ => return,
        };
        for r in items {
            let Some(t) = r.get("type").and_then(|t| t.str()) else {
                continue;
            };
            let mut typ = t.split('@').next().unwrap_or(t).to_ascii_lowercase();
            if let Some(p) = parent {
                if !typ.starts_with("microsoft.") {
                    typ = format!("{p}/{typ}");
                }
            }
            if let Some(c) = r.get("condition") {
                if matches!(self.resolve(c, 0).v, Val::Bool(false)) {
                    continue;
                }
            }
            let name = r
                .get("name")
                .map(|n| self.resolve(n, 0))
                .and_then(|n| n.text())
                .unwrap_or_else(|| "?".into());
            out.push(Res {
                fe: Fe::Arm,
                typ: typ.clone(),
                name: format!("{typ}:{name}"),
                file: file.clone(),
                line: r.o.line,
                body: self.resolve(r, 0),
            });
            if let Some(children) = r.get("resources") {
                self.walk(children, Some(&typ), file, out, d + 1);
            }
        }
    }
}

pub fn arm_resources(root: &Node, file: &Rc<str>) -> Vec<Res> {
    let mut params = HashMap::new();
    if let Some(Val::Map(ps)) = root.get("parameters").map(|p| &p.v) {
        for (name, p) in ps {
            let v = match p.get("defaultValue") {
                Some(d) => d.with_kind("variable"),
                None => Node::new(
                    Val::Unres(format!("parameter {name} has no defaultValue")),
                    Origin {
                        kind: "variable",
                        ..p.o.clone()
                    },
                ),
            };
            params.insert(name.clone(), v);
        }
    }
    let a = Arm {
        stack: Default::default(),
        memo: Default::default(),
        params,
        vars: root.get("variables"),
    };
    let mut out = Vec::new();
    if let Some(rs) = root.get("resources") {
        a.walk(rs, None, file, &mut out, 0);
    }
    out
}
