//! Pulumi programs in TypeScript/JavaScript and Python: resource constructors of the aws, tls,
//! azure (classic) and gcp packages with literal arguments (or module-level constants). Each
//! resource maps to the Terraform resource type it is bridged from, so the Terraform rules apply;
//! argument names are converted from camelCase to snake_case.

use super::model::{Fe, Node, Origin, Res, Val, MAX_DEPTH};
use std::collections::HashMap;
use std::rc::Rc;

const TYPES: &[(&str, &str)] = &[
    ("aws.kms.Key", "aws_kms_key"),
    ("aws.acm.Certificate", "aws_acm_certificate"),
    (
        "aws.acmpca.CertificateAuthority",
        "aws_acmpca_certificate_authority",
    ),
    ("aws.lb.Listener", "aws_lb_listener"),
    ("aws.alb.Listener", "aws_alb_listener"),
    ("aws.cloudfront.Distribution", "aws_cloudfront_distribution"),
    ("aws.apigateway.DomainName", "aws_api_gateway_domain_name"),
    (
        "aws.apigatewayv2.DomainName",
        "aws_apigatewayv2_domain_name",
    ),
    ("aws.transfer.Server", "aws_transfer_server"),
    ("aws.ec2.KeyPair", "aws_key_pair"),
    ("aws.iam.ServerCertificate", "aws_iam_server_certificate"),
    ("aws.iot.Certificate", "aws_iot_certificate"),
    ("tls.PrivateKey", "tls_private_key"),
    ("tls.SelfSignedCert", "tls_self_signed_cert"),
    ("tls.CertRequest", "tls_cert_request"),
    ("tls.LocallySignedCert", "tls_locally_signed_cert"),
    ("azure.keyvault.Key", "azurerm_key_vault_key"),
    (
        "azure.keyvault.Certificate",
        "azurerm_key_vault_certificate",
    ),
    (
        "azure.cdn.FrontdoorCustomDomain",
        "azurerm_cdn_frontdoor_custom_domain",
    ),
    (
        "azure.network.ApplicationGateway",
        "azurerm_application_gateway",
    ),
    ("azure.compute.SshPublicKey", "azurerm_ssh_public_key"),
    (
        "azure.compute.LinuxVirtualMachine",
        "azurerm_linux_virtual_machine",
    ),
    ("gcp.kms.CryptoKey", "google_kms_crypto_key"),
    ("gcp.compute.SSLPolicy", "google_compute_ssl_policy"),
    (
        "gcp.compute.RegionSslPolicy",
        "google_compute_region_ssl_policy",
    ),
    (
        "gcp.certificatemanager.Certificate",
        "google_certificate_manager_certificate",
    ),
    (
        "gcp.compute.SSLCertificate",
        "google_compute_ssl_certificate",
    ),
];

fn package(spec: &str) -> Option<&'static str> {
    match spec {
        "@pulumi/aws" | "pulumi_aws" => Some("aws"),
        "@pulumi/tls" | "pulumi_tls" => Some("tls"),
        "@pulumi/azure" | "pulumi_azure" => Some("azure"),
        "@pulumi/gcp" | "pulumi_gcp" => Some("gcp"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
enum T {
    Id(String),
    Str(String, bool),
    Num(String),
    P(&'static str),
    NL,
    Eof,
}

const PUNCT: &[&str] = &[
    "...", "=>", "**", "==", "!=", "(", ")", "{", "}", "[", "]", ",", ".", ":", ";", "=", "?", "!",
    "+", "-", "*", "/", "%", "<", ">", "&", "|", "@", "~", "^",
];

fn lex(b: &[u8], py: bool) -> Vec<(T, u32)> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1u32;
    while i < b.len() && out.len() < 4_000_000 {
        let c = b[i];
        if c == b'\n' {
            out.push((T::NL, line));
            line += 1;
            i += 1;
            continue;
        }
        if c == b' ' || c == b'\t' || c == b'\r' {
            i += 1;
            continue;
        }
        if (py && c == b'#') || (!py && b[i..].starts_with(b"//")) {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !py && b[i..].starts_with(b"/*") {
            i += 2;
            while i < b.len() && !b[i..].starts_with(b"*/") {
                if b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        // string, with Python prefixes
        let mut j = i;
        let mut fstr = false;
        if py {
            while j < b.len()
                && j - i < 3
                && matches!(b[j].to_ascii_lowercase(), b'r' | b'b' | b'f' | b'u')
            {
                if b[j].eq_ignore_ascii_case(&b'f') {
                    fstr = true;
                }
                j += 1;
            }
            if !(j < b.len() && (b[j] == b'"' || b[j] == b'\'')) {
                j = i;
                fstr = false;
            }
        }
        if j < b.len() && (b[j] == b'"' || b[j] == b'\'' || (!py && b[j] == b'`')) {
            let q = b[j];
            let triple = py && b[j..].starts_with(&[q, q, q]);
            let start_line = line;
            let mut k = j + if triple { 3 } else { 1 };
            let mut s = Vec::new();
            loop {
                if k >= b.len() {
                    break;
                }
                if triple && b[k..].starts_with(&[q, q, q]) {
                    k += 3;
                    break;
                }
                if !triple && b[k] == q {
                    k += 1;
                    break;
                }
                if !triple && q != b'`' && b[k] == b'\n' {
                    break;
                }
                if b[k] == b'\\' && k + 1 < b.len() {
                    let e = b[k + 1];
                    s.push(match e {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'\n' => {
                            line += 1;
                            k += 2;
                            continue;
                        }
                        x => x,
                    });
                    k += 2;
                    continue;
                }
                if b[k] == b'\n' {
                    line += 1;
                }
                s.push(b[k]);
                k += 1;
            }
            let text = String::from_utf8_lossy(&s).into_owned();
            let interp = (q == b'`' && text.contains("${")) || (fstr && text.contains('{'));
            out.push((T::Str(text, interp), start_line));
            i = k;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80 {
            let st = i;
            while i < b.len()
                && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$' || b[i] >= 0x80)
            {
                i += 1;
            }
            out.push((T::Id(String::from_utf8_lossy(&b[st..i]).into_owned()), line));
            continue;
        }
        if c.is_ascii_digit() {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_') {
                i += 1;
            }
            out.push((
                T::Num(String::from_utf8_lossy(&b[st..i]).into_owned()),
                line,
            ));
            continue;
        }
        let mut matched = false;
        for p in PUNCT {
            if b[i..].starts_with(p.as_bytes()) {
                out.push((T::P(p), line));
                i += p.len();
                matched = true;
                break;
            }
        }
        if !matched {
            i += 1;
        }
    }
    out.push((T::Eof, line));
    out
}

fn snake(k: &str) -> String {
    let mut s = String::new();
    for (i, c) in k.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                s.push('_');
            }
            s.push(c.to_ascii_lowercase());
        } else {
            s.push(c);
        }
    }
    match s.as_str() {
        "admin_ssh_keys" => "admin_ssh_key".into(),
        "http_listeners" => "http_listener".into(),
        _ => s,
    }
}

struct Ps<'a> {
    t: Vec<(T, u32)>,
    i: usize,
    file: Rc<str>,
    py: bool,
    consts: &'a HashMap<String, Node>,
}

impl Ps<'_> {
    fn raw(&self) -> &T {
        self.t.get(self.i).map(|x| &x.0).unwrap_or(&T::Eof)
    }
    fn skip_nl(&mut self) {
        while self.raw() == &T::NL {
            self.i += 1;
        }
    }
    fn line(&self) -> u32 {
        self.t
            .get(self.i)
            .or(self.t.last())
            .map(|x| x.1)
            .unwrap_or(1)
    }
    fn n(&self, v: Val, line: u32) -> Node {
        Node::new(v, Origin::new(&self.file, line, "direct"))
    }

    /// Skips one expression (balanced) up to ',' / closing bracket at depth 0.
    fn skip_expr(&mut self) -> String {
        let mut d = 0i64;
        let mut text = String::new();
        loop {
            match self.raw().clone() {
                T::Eof => break,
                T::P(p) if d == 0 && (p == "," || p == ")" || p == "}" || p == "]") => break,
                T::P(p) => {
                    if p == "(" || p == "[" || p == "{" {
                        d += 1;
                    }
                    if p == ")" || p == "]" || p == "}" {
                        d -= 1;
                    }
                    if text.len() < 80 {
                        text.push_str(p);
                    }
                }
                T::Id(x) | T::Num(x) => {
                    if text.len() < 80 {
                        text.push_str(&x);
                    }
                }
                T::Str(..) => {
                    if text.len() < 80 {
                        text.push_str("\"...\"");
                    }
                }
                T::NL => {}
            }
            self.i += 1;
        }
        text
    }

    fn value(&mut self, d: usize) -> Node {
        self.skip_nl();
        let line = self.line();
        if d > MAX_DEPTH {
            let t = self.skip_expr();
            return self.n(Val::Unres(t), line);
        }
        let start = self.i;
        let v = match self.raw().clone() {
            T::Str(s, false) => {
                self.i += 1;
                Some(self.n(Val::Str(s), line))
            }
            T::Num(x) => {
                self.i += 1;
                Some(self.n(Val::Num(x), line))
            }
            T::Id(x) if matches!(x.as_str(), "true" | "True") => {
                self.i += 1;
                Some(self.n(Val::Bool(true), line))
            }
            T::Id(x) if matches!(x.as_str(), "false" | "False") => {
                self.i += 1;
                Some(self.n(Val::Bool(false), line))
            }
            T::Id(x) if matches!(x.as_str(), "null" | "None" | "undefined") => {
                self.i += 1;
                Some(self.n(Val::Null, line))
            }
            T::P("[") => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_nl();
                    match self.raw() {
                        T::P("]") => {
                            self.i += 1;
                            break;
                        }
                        T::P(",") => {
                            self.i += 1;
                        }
                        T::Eof => break,
                        _ => {
                            let before = self.i;
                            items.push(self.value(d + 1));
                            if self.i == before {
                                self.i += 1;
                            }
                        }
                    }
                }
                Some(self.n(Val::List(items), line))
            }
            T::P("{") => {
                self.i += 1;
                Some(self.object(line, d))
            }
            T::Id(x) => {
                // dotted name, maybe a call
                let mut name = x.clone();
                self.i += 1;
                while self.raw() == &T::P(".") {
                    if let Some((T::Id(n), _)) = self.t.get(self.i + 1) {
                        name.push('.');
                        name.push_str(n);
                        self.i += 2;
                    } else {
                        break;
                    }
                }
                if self.raw() == &T::P("(") && self.py {
                    self.i += 1;
                    Some(self.kwargs(line, d))
                } else if matches!(
                    self.raw(),
                    T::P(",") | T::P(")") | T::P("}") | T::P("]") | T::NL
                ) || (self.raw() == &T::P(";"))
                {
                    match self.consts.get(&name) {
                        Some(c) => Some(c.clone()),
                        None => Some(self.n(Val::Unres(name), line)),
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        match v {
            Some(v)
                if matches!(
                    self.raw(),
                    T::P(",") | T::P(")") | T::P("}") | T::P("]") | T::NL | T::Eof | T::P(";")
                ) =>
            {
                v
            }
            _ => {
                self.i = start;
                let t = self.skip_expr();
                if self.i == start && !matches!(self.raw(), T::Eof) {
                    self.i += 1;
                }
                self.n(Val::Unres(format!("expression {t} not evaluated")), line)
            }
        }
    }

    /// TS object literal or Python dict; '{' already consumed.
    fn object(&mut self, line: u32, d: usize) -> Node {
        let mut m: Vec<(String, Node)> = Vec::new();
        loop {
            self.skip_nl();
            match self.raw().clone() {
                T::P("}") => {
                    self.i += 1;
                    break;
                }
                T::P(",") => {
                    self.i += 1;
                }
                T::Eof => break,
                T::P("...") | T::P("**") => {
                    self.i += 1;
                    let _ = self.skip_expr();
                }
                T::Id(k) | T::Str(k, false) => {
                    let kl = self.line();
                    self.i += 1;
                    self.skip_nl();
                    if self.raw() == &T::P(":") {
                        self.i += 1;
                        let v = self.value(d + 1);
                        m.push((snake(&k), v));
                    } else if matches!(self.raw(), T::P(",") | T::P("}")) {
                        let v = self
                            .consts
                            .get(&k)
                            .cloned()
                            .unwrap_or_else(|| self.n(Val::Unres(k.clone()), kl));
                        m.push((snake(&k), v));
                    } else {
                        let _ = self.skip_expr();
                    }
                }
                _ => {
                    let before = self.i;
                    let _ = self.skip_expr();
                    if self.i == before {
                        self.i += 1;
                    }
                }
            }
        }
        self.n(Val::Map(m), line)
    }

    /// Python call arguments after '(' : keyword args -> map; positional args are skipped.
    fn kwargs(&mut self, line: u32, d: usize) -> Node {
        let mut m: Vec<(String, Node)> = Vec::new();
        loop {
            self.skip_nl();
            match self.raw().clone() {
                T::P(")") => {
                    self.i += 1;
                    break;
                }
                T::P(",") => self.i += 1,
                T::Eof => break,
                T::Id(k) if self.t.get(self.i + 1).map(|x| &x.0) == Some(&T::P("=")) => {
                    self.i += 2;
                    let v = self.value(d + 1);
                    if k == "args" || k == "opts" {
                        if k == "args" {
                            if let Val::Map(mm) = v.v {
                                m.extend(mm);
                            }
                        }
                    } else {
                        m.push((snake(&k), v));
                    }
                }
                _ => {
                    let before = self.i;
                    let _ = self.value(d + 1);
                    if self.i == before {
                        self.i += 1;
                    }
                }
            }
        }
        self.n(Val::Map(m), line)
    }
}

pub fn is_pulumi(src: &[u8]) -> bool {
    let s = String::from_utf8_lossy(&src[..src.len().min(1 << 20)]);
    s.contains("@pulumi/") || s.contains("import pulumi") || s.contains("from pulumi")
}

pub fn resources(src: &[u8], file: &Rc<str>, py: bool) -> Vec<Res> {
    let toks = lex(src, py);
    // imports
    let mut alias: HashMap<String, String> = HashMap::new();
    let id = |k: usize| match toks.get(k).map(|x| &x.0) {
        Some(T::Id(s)) => Some(s.clone()),
        _ => None,
    };
    let strv = |k: usize| match toks.get(k).map(|x| &x.0) {
        Some(T::Str(s, _)) => Some(s.clone()),
        _ => None,
    };
    let mut k = 0;
    while k < toks.len() {
        match id(k).as_deref() {
            Some("import") if !py => {
                if toks.get(k + 1).map(|x| &x.0) == Some(&T::P("*"))
                    && id(k + 2).as_deref() == Some("as")
                {
                    if let (Some(a), Some(p)) = (id(k + 3), strv(k + 5).and_then(|s| package(&s))) {
                        alias.insert(a, p.to_string());
                    }
                } else if toks.get(k + 1).map(|x| &x.0) == Some(&T::P("{")) {
                    let mut j = k + 2;
                    let mut names = Vec::new();
                    while j < toks.len() && toks[j].0 != T::P("}") && j < k + 200 {
                        if let (Some(n), Some(T::Id(as_)), Some(a)) =
                            (id(j), toks.get(j + 1).map(|x| &x.0), id(j + 2))
                        {
                            if as_ == "as" {
                                names.push((n, a));
                                j += 3;
                                continue;
                            }
                        }
                        if let Some(n) = id(j) {
                            names.push((n.clone(), n));
                        }
                        j += 1;
                    }
                    if let Some(p) = strv(j + 2).and_then(|s| package(&s)) {
                        for (n, a) in names {
                            alias.insert(a, format!("{p}.{n}"));
                        }
                    }
                } else if let (Some(a), Some("from")) = (id(k + 1), id(k + 2).as_deref()) {
                    if let Some(p) = strv(k + 3).and_then(|s| package(&s)) {
                        alias.insert(a, p.to_string());
                    }
                }
            }
            Some("require") if !py => {
                if let (Some(T::P("=")), Some(a)) = (
                    toks.get(k.wrapping_sub(1)).map(|x| &x.0),
                    id(k.wrapping_sub(2)),
                ) {
                    if let Some(p) = strv(k + 2).and_then(|s| package(&s)) {
                        alias.insert(a, p.to_string());
                    }
                }
            }
            Some("import") if py => {
                if let Some(m) = id(k + 1) {
                    if let Some(p) = package(&m) {
                        let a = if id(k + 2).as_deref() == Some("as") {
                            id(k + 3).unwrap_or(m.clone())
                        } else {
                            m.clone()
                        };
                        alias.insert(a, p.to_string());
                    }
                }
            }
            Some("from") if py => {
                if let (Some(m), Some("import")) = (id(k + 1), id(k + 2).as_deref()) {
                    if let Some(p) = package(&m) {
                        let mut j = k + 3;
                        while j < toks.len() && !matches!(toks[j].0, T::NL | T::Eof) && j < k + 200
                        {
                            if let Some(n) = id(j) {
                                if id(j + 1).as_deref() == Some("as") {
                                    if let Some(a) = id(j + 2) {
                                        alias.insert(a, format!("{p}.{n}"));
                                    }
                                    j += 3;
                                    continue;
                                }
                                alias.insert(n.clone(), format!("{p}.{n}"));
                            }
                            j += 1;
                        }
                    }
                }
            }
            _ => {}
        }
        k += 1;
    }
    // module-level constants: (const|let|var) NAME = literal  /  NAME = literal (Python, column 0)
    let mut consts: HashMap<String, Node> = HashMap::new();
    let empty = HashMap::new();
    let mut p = Ps {
        t: toks.clone(),
        i: 0,
        file: file.clone(),
        py,
        consts: &empty,
    };
    let mut k = 0;
    while k + 3 < toks.len() {
        let at_line_start = k == 0 || toks[k - 1].0 == T::NL;
        let (name_at, eq_at) = if !py && matches!(id(k).as_deref(), Some("const" | "let" | "var")) {
            (k + 1, k + 2)
        } else if py && at_line_start {
            (k, k + 1)
        } else {
            (usize::MAX, 0)
        };
        if name_at != usize::MAX {
            if let (Some(n), Some(T::P("="))) = (id(name_at), toks.get(eq_at).map(|x| &x.0)) {
                if matches!(
                    toks.get(eq_at + 1).map(|x| &x.0),
                    Some(T::Str(_, false)) | Some(T::Num(_))
                ) {
                    p.i = eq_at + 1;
                    let v = p.value(0);
                    if !v.is_unres() {
                        consts.insert(n, v.with_kind("variable"));
                    }
                }
            }
        }
        k += 1;
    }
    // resources
    let mut out = Vec::new();
    let mut p = Ps {
        t: toks.clone(),
        i: 0,
        file: file.clone(),
        py,
        consts: &consts,
    };
    let mut k = 0;
    while k < toks.len() {
        let start = if !py && id(k).as_deref() == Some("new") {
            k + 1
        } else if py && id(k).is_some() && (k == 0 || toks[k - 1].0 != T::P(".")) {
            k
        } else {
            usize::MAX
        };
        if start == usize::MAX {
            k += 1;
            continue;
        }
        let line = toks[k].1;
        let mut j = start;
        let mut parts = Vec::new();
        while let Some(n) = id(j) {
            parts.push(n);
            if toks.get(j + 1).map(|x| &x.0) == Some(&T::P(".")) {
                j += 2;
            } else {
                j += 1;
                break;
            }
        }
        if parts.is_empty() || toks.get(j).map(|x| &x.0) != Some(&T::P("(")) {
            k += 1;
            continue;
        }
        let Some(base) = alias.get(&parts[0]) else {
            k += 1;
            continue;
        };
        let full = std::iter::once(base.clone())
            .chain(parts[1..].iter().cloned())
            .collect::<Vec<_>>()
            .join(".");
        let Some((_, tf)) = TYPES.iter().find(|(pn, _)| *pn == full) else {
            k += 1;
            continue;
        };
        p.i = j + 1;
        p.skip_nl();
        let rname = match p.raw() {
            T::Str(s, _) => s.clone(),
            _ => "?".into(),
        };
        let body = if py {
            p.kwargs(line, 0)
        } else {
            let _ = p.skip_expr();
            if p.raw() == &T::P(",") {
                p.i += 1;
            }
            p.skip_nl();
            if p.raw() == &T::P("{") {
                p.i += 1;
                p.object(line, 0)
            } else {
                p.n(Val::Map(Vec::new()), line)
            }
        };
        out.push(Res {
            fe: Fe::Pulumi,
            typ: tf.to_string(),
            name: format!("{full}({rname})"),
            file: file.clone(),
            line,
            body,
        });
        k = p.i.max(k + 1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ts_and_python() {
        let f: Rc<str> = Rc::from("index.ts");
        let ts = b"import * as aws from \"@pulumi/aws\";\nconst SPEC = \"RSA_2048\";\nconst k = new aws.kms.Key(\"k\", {\n  customerMasterKeySpec: SPEC,\n  description: `x ${y}`,\n});\n";
        let r = resources(ts, &f, false);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].typ, "aws_kms_key");
        let v = r[0].body.get("customer_master_key_spec").unwrap();
        assert_eq!(
            (v.str(), v.o.line, v.o.kind),
            (Some("RSA_2048"), 2, "variable")
        );
        let py = b"import pulumi_aws as aws\nl = aws.lb.Listener(\"l\",\n    protocol=\"HTTPS\",\n    ssl_policy=\"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09\",\n    default_actions=[aws.lb.ListenerDefaultActionArgs(type=\"forward\")])\n";
        let r = resources(py, &Rc::from("__main__.py"), true);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].body.get("ssl_policy").unwrap().o.line, 4);
    }

    #[test]
    fn malformed_does_not_panic() {
        for s in [
            "new aws.kms.Key(",
            "import * as aws from \"@pulumi/aws\"\nnew aws.kms.Key(\"k\", {a: [1, {",
            "aws.kms.Key(x=",
            "'''",
            "`${",
            "import pulumi_aws as aws\naws.kms.Key(**{",
            "{{{{",
        ] {
            let _ = resources(s.as_bytes(), &Rc::from("a.ts"), false);
            let _ = resources(s.as_bytes(), &Rc::from("a.py"), true);
        }
        let deep = format!(
            "import * as aws from \"@pulumi/aws\"\nnew aws.kms.Key(\"k\", {})",
            "{a: ".repeat(5000)
        );
        let _ = resources(deep.as_bytes(), &Rc::from("a.ts"), false);
    }
}
