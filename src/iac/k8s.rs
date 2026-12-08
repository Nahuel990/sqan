//! Kubernetes manifests (cert-manager Certificate, ingress-nginx ConfigMap), ingress-nginx
//! chart values (controller.config), and Helm charts: templates are rendered with the chart's
//! values.yaml for `{{ .Values.x }}` (with default/quote/upper/lower pipes and if/else/with on
//! .Values); a value that comes from values.yaml is reported at its line in values.yaml.

use super::model::{Fe, Node, Origin, Res, Val, MAX_DEPTH};
use super::yaml;
use std::collections::HashMap;
use std::rc::Rc;

pub fn res_of(doc: &Node, fe: Fe, file: &Rc<str>) -> Option<Res> {
    let kind = doc.get("kind")?.str()?.to_string();
    let api = doc.get("apiVersion").and_then(|a| a.str()).unwrap_or("");
    let keep = match kind.as_str() {
        "Certificate" => api.starts_with("cert-manager.io/"),
        "ConfigMap" => true,
        _ => false,
    };
    if !keep {
        return None;
    }
    let name = doc
        .path(&["metadata", "name"])
        .and_then(|n| n.text())
        .unwrap_or_else(|| "?".into());
    Some(Res {
        fe,
        typ: kind.clone(),
        name: format!("{kind}/{name}"),
        file: file.clone(),
        line: doc.o.line,
        body: doc.clone(),
    })
}

/// Plain manifests and chart values files.
pub fn manifest_resources(docs: &[Node], file: &Rc<str>, is_values: bool) -> Vec<Res> {
    let mut out = Vec::new();
    for d in docs {
        if let Some(r) = res_of(d, Fe::K8s, file) {
            out.push(r);
        }
        if is_values && d.path(&["controller", "config"]).is_some() {
            out.push(Res {
                fe: Fe::Helm,
                typ: "ingress-nginx-values".into(),
                name: "values:controller.config".into(),
                file: file.clone(),
                line: d.o.line,
                body: d.clone(),
            });
        }
    }
    out
}

// ---------- Helm ----------

struct Sub {
    text: String,
    o: Origin,
}

enum Frame {
    Cond { parent: bool, taken: bool },
    Other { parent: bool },
}

fn split_pipes(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = None;
    for c in s.chars() {
        match q {
            Some(x) if c == x => {
                q = None;
                cur.push(c)
            }
            Some(_) => cur.push(c),
            None if c == '"' || c == '`' => {
                q = Some(c);
                cur.push(c)
            }
            None if c == '|' => out.push(std::mem::take(&mut cur)),
            None => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|x| x.trim().to_string()).collect()
}

fn words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = None;
    for c in s.chars() {
        match q {
            Some(x) if c == x => {
                q = None;
                cur.push(c);
            }
            Some(_) => cur.push(c),
            None if c == '"' || c == '`' => {
                q = Some(c);
                cur.push(c);
            }
            None if c.is_whitespace() || c == '(' || c == ')' => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct Render<'a> {
    values: Option<&'a Node>,
    tfile: Rc<str>,
}

/// A value inside an action: Some(node) or None (unknown).
enum HV {
    Val(Node),
    Missing,
    Unknown,
}

impl Render<'_> {
    fn lookup(&self, path: &str, line: u32) -> HV {
        let p = path.trim_start_matches('$');
        let Some(rest) = p.strip_prefix(".Values") else {
            return HV::Unknown;
        };
        let Some(v) = self.values else {
            return HV::Unknown;
        };
        let rest = rest.trim_start_matches('.');
        if rest.is_empty() {
            return HV::Val(v.clone());
        }
        let mut cur = v;
        for k in rest.split('.') {
            match cur.get(k) {
                Some(n) => cur = n,
                None => return HV::Missing,
            }
        }
        let _ = line;
        HV::Val(cur.with_kind("variable"))
    }

    fn literal(&self, w: &str, line: u32) -> Option<Node> {
        let o = Origin::new(&self.tfile, line, "direct");
        if (w.starts_with('"') && w.ends_with('"') && w.len() >= 2)
            || (w.starts_with('`') && w.ends_with('`') && w.len() >= 2)
        {
            return Some(Node::new(Val::Str(w[1..w.len() - 1].to_string()), o));
        }
        match w {
            "true" => Some(Node::new(Val::Bool(true), o)),
            "false" => Some(Node::new(Val::Bool(false), o)),
            _ if w.parse::<f64>().is_ok() => Some(Node::new(Val::Num(w.to_string()), o)),
            _ => None,
        }
    }

    fn arg(&self, w: &str, line: u32) -> HV {
        if w.contains(".Values") {
            return self.lookup(w, line);
        }
        match self.literal(w, line) {
            Some(n) => HV::Val(n),
            None => HV::Unknown,
        }
    }

    /// Evaluates a pipeline; returns (value, quoted?).
    fn pipeline(&self, s: &str, line: u32) -> (HV, Option<char>) {
        let mut cur = HV::Unknown;
        let mut quote = None;
        for (k, cmd) in split_pipes(s).iter().enumerate() {
            let w = words(cmd);
            let Some(f) = w.first() else {
                return (HV::Unknown, None);
            };
            // in a pipe, the previous value is the last argument
            let mut args: Vec<HV> = w[1..].iter().map(|a| self.arg(a, line)).collect();
            if k > 0 {
                args.push(std::mem::replace(&mut cur, HV::Unknown));
            }
            cur = match f.as_str() {
                "default" => {
                    let mut it = args.into_iter();
                    let def = it.next().unwrap_or(HV::Unknown);
                    let given = it.next().unwrap_or(HV::Missing);
                    match given {
                        HV::Val(n) if n.truthy() == Some(true) => HV::Val(n),
                        HV::Val(_) | HV::Missing => def,
                        HV::Unknown => HV::Unknown,
                    }
                }
                "quote" | "squote" => {
                    quote = Some(if f == "quote" { '"' } else { '\'' });
                    args.pop().unwrap_or(HV::Unknown)
                }
                "upper" | "lower" | "toString" | "trim" => match args.pop() {
                    Some(HV::Val(n)) => match n.text() {
                        Some(t) => HV::Val(Node::new(
                            Val::Str(match f.as_str() {
                                "upper" => t.to_uppercase(),
                                "lower" => t.to_lowercase(),
                                "trim" => t.trim().to_string(),
                                _ => t,
                            }),
                            n.o,
                        )),
                        None => HV::Unknown,
                    },
                    Some(x) => x,
                    None => HV::Unknown,
                },
                _ if k == 0 && w.len() == 1 => self.arg(f, line),
                _ => HV::Unknown,
            };
        }
        (cur, quote)
    }

    fn cond(&self, s: &str, line: u32) -> Option<bool> {
        let w = words(s);
        match w.as_slice() {
            [x] => match self.arg(x, line) {
                HV::Val(n) => n.truthy(),
                HV::Missing => Some(false),
                HV::Unknown => None,
            },
            [not, x] if not == "not" => match self.arg(x, line) {
                HV::Val(n) => n.truthy().map(|b| !b),
                HV::Missing => Some(true),
                HV::Unknown => None,
            },
            [op, a, b] if op == "eq" || op == "ne" => {
                let t = |h: HV| match h {
                    HV::Val(n) => n.text(),
                    _ => None,
                };
                let (x, y) = (t(self.arg(a, line))?, t(self.arg(b, line))?);
                Some((x == y) == (op == "eq"))
            }
            _ => None,
        }
    }

    fn render(&self, src: &str) -> (String, HashMap<u32, Vec<Sub>>) {
        let mut out = String::with_capacity(src.len());
        let mut subs: HashMap<u32, Vec<Sub>> = HashMap::new();
        let mut stack: Vec<Frame> = Vec::new();
        let mut active = true;
        let mut line: u32 = 1;
        let mut rest = src;
        let emit = |out: &mut String, s: &str, active: bool| {
            if active {
                out.push_str(s);
            } else {
                out.extend(s.chars().filter(|c| *c == '\n'));
            }
        };
        while let Some(i) = rest.find("{{") {
            let lit = &rest[..i];
            emit(&mut out, lit, active);
            line += lit.matches('\n').count() as u32;
            let after = &rest[i + 2..];
            let Some(j) = after.find("}}") else {
                rest = &rest[i..];
                break;
            };
            let raw = &after[..j];
            rest = &after[j + 2..];
            let nl = raw.matches('\n').count() as u32;
            let act = raw.trim_start_matches('-').trim_end_matches('-').trim();
            let kw = act.split_whitespace().next().unwrap_or("");
            match kw {
                _ if act.starts_with("/*") => {}
                "if" | "with" => {
                    let c = self.cond(act[kw.len()..].trim(), line);
                    let take = c.unwrap_or(true);
                    stack.push(Frame::Cond {
                        parent: active,
                        taken: take,
                    });
                    active = active && take;
                }
                "else" => {
                    if let Some(Frame::Cond { parent, taken }) = stack.last_mut() {
                        let tail = act[4..].trim();
                        if *taken {
                            active = false;
                        } else if let Some(c) = tail.strip_prefix("if") {
                            let take = self.cond(c.trim(), line).unwrap_or(true);
                            *taken = take;
                            active = *parent && take;
                        } else {
                            *taken = true;
                            active = *parent;
                        }
                    }
                }
                "range" => {
                    stack.push(Frame::Other { parent: active });
                }
                "define" | "block" => {
                    stack.push(Frame::Other { parent: active });
                    active = false;
                }
                "end" => {
                    active = match stack.pop() {
                        Some(Frame::Cond { parent, .. }) | Some(Frame::Other { parent }) => parent,
                        None => true,
                    };
                }
                _ if active => {
                    let (v, q) = self.pipeline(act, line);
                    if let HV::Val(n) = v {
                        if let Some(t) = n.text() {
                            if !t.contains('\n') && !t.contains("{{") {
                                subs.entry(line).or_default().push(Sub {
                                    text: t.clone(),
                                    o: n.o.clone(),
                                });
                                match q {
                                    Some(c) => {
                                        out.push(c);
                                        out.push_str(&t);
                                        out.push(c);
                                    }
                                    None => out.push_str(&t),
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            for _ in 0..nl {
                out.push('\n');
            }
            line += nl;
            if stack.len() > MAX_DEPTH {
                break;
            }
        }
        emit(&mut out, rest, active);
        (out, subs)
    }
}

fn fix_origins(n: &mut Node, subs: &HashMap<u32, Vec<Sub>>, d: usize) {
    if d > MAX_DEPTH {
        return;
    }
    match &mut n.v {
        Val::Map(m) => m.iter_mut().for_each(|(_, v)| fix_origins(v, subs, d + 1)),
        Val::List(l) => l.iter_mut().for_each(|v| fix_origins(v, subs, d + 1)),
        _ => {
            if let (Some(t), Some(ss)) = (n.text(), subs.get(&n.o.line)) {
                if let Some(s) = ss.iter().find(|s| s.text == t) {
                    n.o = s.o.clone();
                }
            }
        }
    }
}

/// One chart: values.yaml (parsed) + templates (rel path, contents).
pub fn helm_resources(values: Option<&Node>, templates: &[(String, Vec<u8>)]) -> Vec<Res> {
    let mut out = Vec::new();
    for (rel, data) in templates {
        let tfile: Rc<str> = Rc::from(rel.as_str());
        let r = Render {
            values,
            tfile: tfile.clone(),
        };
        let src = String::from_utf8_lossy(data);
        let (text, subs) = r.render(&src);
        for mut d in yaml::parse(text.as_bytes(), &tfile) {
            fix_origins(&mut d, &subs, 0);
            if let Some(x) = res_of(&d, Fe::Helm, &tfile) {
                out.push(x);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_values() {
        let vf: Rc<str> = Rc::from("c/values.yaml");
        let vals = yaml::parse(
            b"cert:\n  enabled: true\n  algo: ECDSA\nother: false\n",
            &vf,
        );
        let t = b"{{- if .Values.cert.enabled }}\napiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: {{ .Values.name | default \"x\" }}\nspec:\n  privateKey:\n    algorithm: {{ .Values.cert.algo | quote }}\n{{- end }}\n{{ if .Values.other }}\n---\napiVersion: cert-manager.io/v1\nkind: Certificate\n{{ end }}\n";
        let rs = helm_resources(
            vals.first(),
            &[("c/templates/cert.yaml".to_string(), t.to_vec())],
        );
        assert_eq!(rs.len(), 1);
        let a = rs[0]
            .body
            .path(&["spec", "privateKey", "algorithm"])
            .unwrap();
        assert_eq!(a.str(), Some("ECDSA"));
        assert_eq!(
            (&*a.o.file, a.o.line, a.o.kind),
            ("c/values.yaml", 3, "variable")
        );
        assert_eq!(rs[0].name, "Certificate/x");
    }

    #[test]
    fn malformed_templates_do_not_panic() {
        for t in [
            "{{",
            "{{ end }}{{ end }}",
            "{{ else }}",
            "{{ if }}",
            "{{ .Values. }}",
            "{{ default }}",
            "{{ | | }}",
            "{{ \"unterminated }}",
        ] {
            let _ = helm_resources(None, &[("t.yaml".to_string(), t.as_bytes().to_vec())]);
        }
        let deep = "{{ if .Values.x }}".repeat(500);
        let _ = helm_resources(None, &[("t.yaml".to_string(), deep.into_bytes())]);
    }
}
