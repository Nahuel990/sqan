//! Terraform provider versions: `.terraform.lock.hcl` (exact version selected by `terraform init`)
//! and `required_providers` constraints. Used to state which provider version a finding was made
//! for, and to stop applying a provider-side default to a version it was not checked for.

use super::hcl::{self, Expr, E};
use super::model::Finding;
use std::collections::BTreeMap;

/// One provider version source for a directory.
#[derive(Clone, Debug)]
struct Pin {
    /// e.g. hashicorp/aws
    source: String,
    /// exact version (lock file) or constraint (required_providers)
    version: String,
    exact: bool,
}

#[derive(Default)]
pub struct Providers {
    /// dir -> provider local name (aws, google, ...) -> pin, from .terraform.lock.hcl
    locks: BTreeMap<String, BTreeMap<String, Pin>>,
    /// dir -> local name -> pin, from terraform { required_providers { ... } }
    constraints: BTreeMap<String, BTreeMap<String, Pin>>,
}

/// Provider-side defaults sqan applies (schema `Default:` in the provider source), with the
/// provider major versions whose source was read: first release of each major and the latest
/// release (aws v3.0.0, v4.0.0, v5.0.0, v6.0.0, v6.75.0; google v4.0.0, v5.0.0, v6.0.0, v7.0.0,
/// v8.12.0; read 2026-12-08). Defaults set by the cloud service (ACM, ELB, Front Door, Cloud
/// Load Balancing) do not depend on the provider version and are not listed.
const CHECKED: &[(&str, &str, &str, u32, u32)] = &[
    ("aws", "aws_kms_key", "customer_master_key_spec", 3, 6),
    (
        "aws",
        "aws_cloudfront_distribution",
        "viewer_certificate.minimum_protocol_version",
        3,
        6,
    ),
    ("google", "google_kms_crypto_key", "purpose", 4, 8),
];

fn dir_of(rel: &str) -> &str {
    rel.rfind('/').map(|i| &rel[..i]).unwrap_or("")
}

fn lit(e: &E) -> Option<String> {
    match &e.e {
        Expr::Tmpl(p) => {
            let mut s = String::new();
            for x in p {
                match x {
                    hcl::TPart::Lit(l) => s.push_str(l),
                    _ => return None,
                }
            }
            Some(s)
        }
        _ => None,
    }
}

/// Local name of a provider source: registry.terraform.io/hashicorp/aws -> aws.
fn local_name(source: &str) -> String {
    source.rsplit('/').next().unwrap_or(source).to_string()
}

fn short_source(source: &str) -> String {
    let parts: Vec<&str> = source.split('/').collect();
    if parts.len() >= 2 {
        parts[parts.len() - 2..].join("/")
    } else {
        source.to_string()
    }
}

impl Providers {
    /// files: (rel path, contents) of .tf files and .terraform.lock.hcl files.
    pub fn load(files: &[(String, Vec<u8>)]) -> Providers {
        let mut p = Providers::default();
        for (rel, data) in files {
            let dir = dir_of(rel).to_string();
            let base = rel.rsplit('/').next().unwrap_or(rel);
            if base == ".terraform.lock.hcl" {
                let body = hcl::parse(data);
                for b in body.blocks.iter().filter(|b| b.typ == "provider") {
                    let (Some(src), Some(v)) = (
                        b.labels.first(),
                        b.body.attr("version").and_then(|a| lit(&a.expr)),
                    ) else {
                        continue;
                    };
                    p.locks.entry(dir.clone()).or_default().insert(
                        local_name(src),
                        Pin {
                            source: short_source(src),
                            version: v,
                            exact: true,
                        },
                    );
                }
            } else if rel.ends_with(".tf") {
                let body = hcl::parse(data);
                for t in body.blocks.iter().filter(|b| b.typ == "terraform") {
                    for rp in t
                        .body
                        .blocks
                        .iter()
                        .filter(|b| b.typ == "required_providers")
                    {
                        for a in &rp.body.attrs {
                            let (source, version) = match &a.expr.e {
                                Expr::Obj(items) => {
                                    let mut s = None;
                                    let mut v = None;
                                    for (k, x) in items {
                                        let key = match &k.e {
                                            Expr::Ref(r, st) if st.is_empty() => r.clone(),
                                            _ => lit(k).unwrap_or_default(),
                                        };
                                        match key.as_str() {
                                            "source" => s = lit(x),
                                            "version" => v = lit(x),
                                            _ => {}
                                        }
                                    }
                                    (s, v)
                                }
                                _ => (None, lit(&a.expr)),
                            };
                            let Some(version) = version else { continue };
                            let source = source.unwrap_or_else(|| format!("hashicorp/{}", a.name));
                            p.constraints.entry(dir.clone()).or_default().insert(
                                a.name.clone(),
                                Pin {
                                    source: short_source(&source),
                                    version,
                                    exact: false,
                                },
                            );
                        }
                    }
                }
            }
        }
        p
    }

    /// Lock file in the directory or the nearest parent; else a constraint in the directory or
    /// the nearest parent.
    fn pin(&self, dir: &str, name: &str) -> Option<Pin> {
        for map in [&self.locks, &self.constraints] {
            let mut d = dir.to_string();
            loop {
                if let Some(p) = map.get(&d).and_then(|m| m.get(name)) {
                    return Some(p.clone());
                }
                if d.is_empty() {
                    break;
                }
                d = dir_of(&d).to_string();
            }
        }
        None
    }

    /// Sets the provider field of a Terraform finding made for resource type `typ` and, for a
    /// provider-side default, checks that the pinned version is one the default was checked for.
    pub fn annotate(&self, f: &mut Finding, typ: &str, res_file: &str) {
        let name = typ.split('_').next().unwrap_or("");
        if name.is_empty() || name.starts_with('@') {
            return;
        }
        let pin = self.pin(dir_of(res_file), name);
        f.provider = match &pin {
            Some(p) if p.exact => format!("{} {} (.terraform.lock.hcl)", p.source, p.version),
            Some(p) => format!(
                "{} {} (required_providers, no lock file)",
                p.source, p.version
            ),
            None => format!("{name}: version not pinned in the files"),
        };
        if f.kind != "default" {
            return;
        }
        let Some(&(_, _, _, lo, hi)) = CHECKED
            .iter()
            .find(|(_, t, a, _, _)| *t == typ && *a == f.attribute)
        else {
            return;
        };
        let range = format!("provider major versions {lo} to {hi}");
        match pin {
            Some(p) if p.exact => {
                let major = p.version.split('.').next().and_then(|m| m.parse::<u32>().ok());
                match major {
                    Some(m) if m >= lo && m <= hi => {
                        f.reason = format!("{}. Default checked in the provider source for {range}; locked {}.", f.reason.trim_end_matches('.'), p.version);
                    }
                    _ => {
                        f.class = super::classify::UNKNOWN;
                        f.algorithm = None;
                        f.reason = format!(
                            "not set; provider {} {} is outside {range}, where sqan checked this default. {}",
                            p.source,
                            p.version,
                            f.reason.trim_start_matches("not set; ")
                        );
                    }
                }
            }
            _ => {
                f.reason = format!(
                    "{}. Default checked in the provider source for {range}; the exact version is not pinned by a lock file.",
                    f.reason.trim_end_matches('.')
                )
            }
        }
    }
}
