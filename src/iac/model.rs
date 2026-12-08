//! Common value tree for every IaC front end. Each value carries where it was set.

use std::rc::Rc;

/// Max nesting for every parser and evaluator in IaC mode.
pub const MAX_DEPTH: usize = 96;
/// Max bytes of one IaC file that is parsed.
pub const MAX_FILE: usize = 8 << 20;

#[derive(Debug, Clone, PartialEq)]
pub struct Origin {
    pub file: Rc<str>,
    pub line: u32,
    /// direct | variable | default | module | override
    pub kind: &'static str,
}

impl Origin {
    pub fn new(file: &Rc<str>, line: u32, kind: &'static str) -> Origin {
        Origin {
            file: file.clone(),
            line,
            kind,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
    /// could not be resolved from the files; text says what it was
    Unres(String),
    /// resolved only under conditions that are not resolvable from the files:
    /// (condition text, value used when it holds); otherwise the value is unknown
    Maybe(Vec<(String, Node)>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub v: Val,
    pub o: Origin,
}

impl Node {
    pub fn new(v: Val, o: Origin) -> Node {
        Node { v, o }
    }
    /// Map member by exact key. A list (repeated Terraform block) is looked through to its first item.
    pub fn get(&self, key: &str) -> Option<&Node> {
        match &self.v {
            Val::Map(m) => m.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            Val::List(l) => l.first().and_then(|n| n.get(key)),
            _ => None,
        }
    }
    /// Map member, key compared without case.
    pub fn get_ci(&self, key: &str) -> Option<&Node> {
        match &self.v {
            Val::Map(m) => m
                .iter()
                .rev()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v),
            Val::List(l) => l.first().and_then(|n| n.get_ci(key)),
            _ => None,
        }
    }
    pub fn path(&self, keys: &[&str]) -> Option<&Node> {
        let mut n = self;
        for k in keys {
            n = n.get(k)?;
        }
        Some(n)
    }
    /// Scalar as text (strings, numbers, booleans).
    pub fn text(&self) -> Option<String> {
        match &self.v {
            Val::Str(s) | Val::Num(s) => Some(s.clone()),
            Val::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match &self.v {
            Val::Str(s) | Val::Num(s) => Some(s),
            _ => None,
        }
    }
    pub fn items(&self) -> &[Node] {
        match &self.v {
            Val::List(l) => l,
            _ => std::slice::from_ref(self),
        }
    }
    pub fn is_unres(&self) -> bool {
        matches!(self.v, Val::Unres(_) | Val::Maybe(_))
    }
    /// Truthiness for Helm-style conditions; None = not known.
    pub fn truthy(&self) -> Option<bool> {
        match &self.v {
            Val::Null => Some(false),
            Val::Bool(b) => Some(*b),
            Val::Num(s) => Some(s.parse::<f64>().map(|x| x != 0.0).unwrap_or(true)),
            Val::Str(s) => Some(!s.is_empty()),
            Val::List(l) => Some(!l.is_empty()),
            Val::Map(m) => Some(!m.is_empty()),
            Val::Unres(_) | Val::Maybe(_) => None,
        }
    }
    /// Copy with every origin's kind replaced (used when a value is fed through a reference).
    pub fn with_kind(&self, kind: &'static str) -> Node {
        let v = match &self.v {
            Val::List(l) => Val::List(l.iter().map(|n| n.with_kind(kind)).collect()),
            Val::Map(m) => Val::Map(
                m.iter()
                    .map(|(k, n)| (k.clone(), n.with_kind(kind)))
                    .collect(),
            ),
            x => x.clone(),
        };
        Node {
            v,
            o: Origin {
                kind,
                ..self.o.clone()
            },
        }
    }
}

/// Which front end produced a resource (decides naming and which defaults apply).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fe {
    Terraform,
    Pulumi,
    Cfn,
    Arm,
    Bicep,
    K8s,
    Helm,
}

#[derive(Debug, Clone)]
pub struct Res {
    pub fe: Fe,
    /// Terraform type (also for Pulumi), CFN type, ARM type (lower case, no api version), k8s kind
    pub typ: String,
    /// display name, e.g. aws_kms_key.this or Resources.MyKey
    pub name: String,
    pub file: Rc<str>,
    pub line: u32,
    pub body: Node,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub file: String,
    pub line: u32,
    pub resource: String,
    pub attribute: String,
    pub value: String,
    pub class: &'static str,
    pub algorithm: Option<&'static str>,
    pub kind: &'static str,
    pub reason: String,
    pub source_url: String,
    /// Terraform provider and version the finding was made for (empty for other front ends)
    pub provider: String,
}
