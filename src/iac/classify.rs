//! Value classifiers: a key spec, TLS/SSH policy name, PEM block or public key string ->
//! class + algorithm family + reason + doc URL. TLS/SSH policy verdicts come from the tables
//! generated from AWS documentation (src/aws_policies.rs); unknown names are never guessed.

use crate::aws_policies::{
    PolicyRow, APIGW_POLICIES, CLOUDFRONT_POLICIES, ELB_POLICIES, TRANSFER_SSH_POLICIES,
};
use crate::pem;

pub const QV: &str = "qv";
pub const HYBRID: &str = "pq-hybrid-with-classic";
pub const PQ: &str = "pq";
pub const NA: &str = "not-applicable";
pub const UNKNOWN: &str = "unknown";

pub const KMS_URL: &str = "https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html";
pub const TF_KMS_URL: &str =
    "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/kms_key";
pub const ACM_URL: &str =
    "https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html";
pub const ACMPCA_URL: &str = "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/acmpca_certificate_authority";
pub const ALB_URL: &str = "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html";
pub const NLB_URL: &str =
    "https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html";
pub const CF_URL: &str = "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html";
pub const TF_CF_URL: &str = "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudfront_distribution";
pub const APIGW_URL: &str = "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html";
pub const TRANSFER_URL: &str =
    "https://docs.aws.amazon.com/transfer/latest/userguide/security-policies.html";
pub const TF_TRANSFER_URL: &str =
    "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/transfer_server";
pub const EC2_KP_URL: &str = "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-keypair.html";
pub const TLS_KEY_URL: &str =
    "https://registry.terraform.io/providers/hashicorp/tls/latest/docs/resources/private_key";
pub const AZ_KV_KEY_URL: &str =
    "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault_key";
pub const AZ_KV_CERT_URL: &str = "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault_certificate";
pub const AZ_FD_URL: &str =
    "https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy";
pub const AZ_AGW_URL: &str = "https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview";
pub const ARM_KEY_URL: &str =
    "https://learn.microsoft.com/en-us/azure/templates/microsoft.keyvault/vaults/keys";
pub const GCP_KMS_URL: &str =
    "https://docs.cloud.google.com/kms/docs/reference/rest/v1/CryptoKeyVersionAlgorithm";
pub const GCP_PQ_URL: &str = "https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls";
pub const CM_URL: &str = "https://cert-manager.io/docs/reference/api-docs/";
pub const NGINX_URL: &str =
    "https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/";

#[derive(Debug, Clone)]
pub struct Verdict {
    pub class: &'static str,
    pub alg: Option<&'static str>,
    pub reason: String,
    pub url: String,
}

pub fn v(
    class: &'static str,
    alg: Option<&'static str>,
    reason: impl Into<String>,
    url: &str,
) -> Verdict {
    Verdict {
        class,
        alg,
        reason: reason.into(),
        url: url.to_string(),
    }
}

/// Algorithm family of a quantum-vulnerable verdict; None for pq / not-applicable / unknown.
fn qv(alg: &'static str, reason: impl Into<String>, url: &str) -> Verdict {
    v(QV, Some(alg), reason, url)
}

pub fn kms_class(spec: &str) -> Verdict {
    let u = KMS_URL;
    let r = |w: &str| format!("KMS key spec {spec}: {w}");
    if spec.starts_with("RSA_") {
        qv("RSA", r("RSA key pair"), u)
    } else if spec == "ECC_NIST_EDWARDS25519" {
        qv("ED", r("Ed25519 key pair"), u)
    } else if spec.starts_with("ECC_") {
        qv("EC", r("elliptic curve key pair"), u)
    } else if spec == "SM2" {
        qv("EC", r("SM2 elliptic curve key pair"), u)
    } else if spec.starts_with("ML_DSA_") {
        v(
            PQ,
            None,
            r("ML-DSA (FIPS 204) post-quantum signature key"),
            u,
        )
    } else if spec.starts_with("ML_KEM_") {
        v(PQ, None, r("ML-KEM (FIPS 203) post-quantum KEM key"), u)
    } else if spec == "SYMMETRIC_DEFAULT" {
        v(NA, None, r("symmetric key"), u)
    } else if spec.starts_with("HMAC_") {
        v(NA, None, r("HMAC key"), u)
    } else {
        v(UNKNOWN, None, r("key spec not known to sqan"), u)
    }
}

/// ACM key algorithm, API spelling (RSA_2048, EC_prime256v1) or with dashes; bare "RSA"/"EC" too.
pub fn acm_class(alg: &str) -> Verdict {
    let n = alg.replace('-', "_").to_ascii_uppercase();
    if n.starts_with("RSA") {
        qv("RSA", format!("ACM key algorithm {alg}: RSA key"), ACM_URL)
    } else if n.starts_with("EC") {
        qv(
            "EC",
            format!("ACM key algorithm {alg}: elliptic curve key"),
            ACM_URL,
        )
    } else {
        v(
            UNKNOWN,
            None,
            format!("ACM key algorithm {alg}: not known to sqan"),
            ACM_URL,
        )
    }
}

/// ACM Private CA key algorithm (RSA_*, EC_*, ML_DSA_*, SM2).
pub fn acmpca_class(alg: &str) -> Verdict {
    let u = ACMPCA_URL;
    if alg.starts_with("RSA_") {
        qv("RSA", format!("CA key algorithm {alg}: RSA"), u)
    } else if alg.starts_with("EC_") {
        qv("EC", format!("CA key algorithm {alg}: elliptic curve"), u)
    } else if alg == "SM2" {
        qv(
            "EC",
            format!("CA key algorithm {alg}: SM2 elliptic curve"),
            u,
        )
    } else if alg.starts_with("ML_DSA_") {
        v(
            PQ,
            None,
            format!("CA key algorithm {alg}: ML-DSA post-quantum signature"),
            u,
        )
    } else {
        v(
            UNKNOWN,
            None,
            format!("CA key algorithm {alg}: not known to sqan"),
            u,
        )
    }
}

fn fam_alg(fam: &str) -> Option<&'static str> {
    match fam {
        "RSA" => Some("RSA"),
        "EC" => Some("EC"),
        "ED" => Some("ED"),
        "DH" => Some("DH"),
        _ => None,
    }
}

/// First PEM block that names a key or certificate.
pub fn pem_verdict(body: &str, url: &str) -> Verdict {
    let mut rest = body.as_bytes();
    for _ in 0..64 {
        let (blk, r) = pem::decode(rest);
        let Some(b) = blk else { break };
        rest = r;
        let fam = pem::pem_family(&b);
        let typ = String::from_utf8_lossy(&b.typ).into_owned();
        match fam {
            "RSA" | "EC" | "ED" | "DH" => {
                return qv(
                    fam_alg(fam).unwrap_or("RSA"),
                    format!("PEM {typ}: public key family {fam}"),
                    url,
                )
            }
            "DSA" => return v(QV, None, format!("PEM {typ}: DSA key"), url),
            _ => {}
        }
    }
    if body.contains("-----BEGIN ") {
        return v(
            UNKNOWN,
            None,
            "PEM block found, key family not recognized",
            url,
        );
    }
    v(UNKNOWN, None, "no PEM block in the value", url)
}

/// OpenSSH public key line ("ssh-rsa AAAA...").
pub fn ssh_pub_verdict(key: &str, url: &str) -> Verdict {
    let t = key.trim_start();
    let first = t.split_whitespace().next().unwrap_or("");
    let r = |w: &str| format!("SSH public key type {first}: {w}");
    match first {
        "ssh-rsa" => qv("RSA", r("RSA"), url),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" | "ssh-ed448" => qv("ED", r("EdDSA"), url),
        "ssh-dss" => v(QV, None, r("DSA"), url),
        _ if first.starts_with("ecdsa-sha2-") || first.starts_with("sk-ecdsa-sha2-") => {
            qv("EC", r("ECDSA"), url)
        }
        _ if t.contains("-----BEGIN ") => pem_verdict(t, url),
        _ => v(UNKNOWN, None, "public key type not recognized", url),
    }
}

/// lb: Some("alb"|"nlb") or None (try both tables).
pub fn elb_class(lb: Option<&str>, policy: &str) -> Verdict {
    let lbs: &[&str] = match lb {
        Some("alb") => &["alb"],
        Some("nlb") => &["nlb"],
        _ => &["alb", "nlb"],
    };
    for l in lbs {
        if let Some(p) = ELB_POLICIES.iter().find(|p| p.lb == *l && p.name == policy) {
            let head = format!("ELB security policy {policy} (doc table, {l}, {})", p.basis);
            if !p.pq {
                return qv(
                    "EC",
                    format!("{head}: no post-quantum key exchange, classic groups only"),
                    p.source,
                );
            }
            return match p.classic_groups {
                Some(true) => v(
                    HYBRID,
                    Some("EC"),
                    format!(
                        "{head}: post-quantum hybrid groups offered, classic groups still accepted"
                    ),
                    p.source,
                ),
                Some(false) => v(
                    PQ,
                    None,
                    format!("{head}: post-quantum groups only"),
                    p.source,
                ),
                None => v(
                    UNKNOWN,
                    None,
                    format!("{head}: post-quantum, classic groups not documented"),
                    p.source,
                ),
            };
        }
    }
    let url = if lb == Some("nlb") { NLB_URL } else { ALB_URL };
    v(
        UNKNOWN,
        None,
        format!("ELB security policy {policy}: not in the AWS-doc policy table"),
        url,
    )
}

fn table_class(
    table: &'static [PolicyRow],
    url: &'static str,
    what: &str,
    policy: &str,
) -> Verdict {
    match table.iter().find(|p| p.name == policy) {
        Some(p) => v(
            p.class,
            if p.class == QV || p.class == HYBRID {
                Some("EC")
            } else {
                None
            },
            format!("{what} {policy}: {}", p.reason),
            p.source,
        ),
        None => v(
            UNKNOWN,
            None,
            format!("{what} {policy}: not in the AWS-doc policy table"),
            url,
        ),
    }
}

pub fn cloudfront_class(policy: &str) -> Verdict {
    table_class(
        CLOUDFRONT_POLICIES,
        CF_URL,
        "CloudFront security policy",
        policy,
    )
}

pub fn apigw_class(policy: &str) -> Verdict {
    table_class(
        APIGW_POLICIES,
        APIGW_URL,
        "API Gateway security policy",
        policy,
    )
}

/// protocols: None = not known.
pub fn transfer_class(policy: &str, protocols: Option<&[String]>) -> Verdict {
    let Some(p) = TRANSFER_SSH_POLICIES.iter().find(|p| p.name == policy) else {
        return v(
            UNKNOWN,
            None,
            format!("Transfer security policy {policy}: not in the AWS-doc policy table"),
            TRANSFER_URL,
        );
    };
    let alg = |c: &str| {
        if c == QV || c == HYBRID {
            Some("EC")
        } else {
            None
        }
    };
    let Some(protocols) = protocols else {
        return v(UNKNOWN, None, format!("Transfer security policy {policy}: protocols not known, SSH policy applies only to SFTP"), p.source);
    };
    let has = |x: &str| protocols.iter().any(|y| y.eq_ignore_ascii_case(x));
    if has("SFTP") {
        if has("FTPS") && p.class == PQ {
            return v(
                HYBRID,
                Some("EC"),
                format!(
                    "{}; FTPS is also enabled and its TLS ciphers are classic ECDHE",
                    p.reason
                ),
                p.source,
            );
        }
        return v(
            p.class,
            alg(p.class),
            format!("Transfer security policy {policy}: {}", p.reason),
            p.source,
        );
    }
    v(UNKNOWN, None, format!("Transfer security policy {policy}: protocols {protocols:?} without SFTP, the SSH key exchange list does not apply"), p.source)
}

/// tls_private_key.algorithm
pub const GCP_DNS_URL: &str =
    "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/dns_managed_zone";

/// Cloud DNS DNSSEC key algorithm (google_dns_managed_zone default_key_specs.algorithm).
pub fn dnssec_alg_class(alg: &str) -> Verdict {
    match alg.to_ascii_lowercase().as_str() {
        "rsasha1" | "rsasha256" | "rsasha512" => qv(
            "RSA",
            format!("DNSSEC algorithm {alg}: RSA signatures"),
            GCP_DNS_URL,
        ),
        "ecdsap256sha256" | "ecdsap384sha384" => qv(
            "EC",
            format!("DNSSEC algorithm {alg}: ECDSA signatures"),
            GCP_DNS_URL,
        ),
        _ => v(
            UNKNOWN,
            None,
            format!("DNSSEC algorithm {alg}: not known to sqan"),
            GCP_DNS_URL,
        ),
    }
}

pub fn tls_key_class(alg: &str) -> Verdict {
    match alg.to_ascii_uppercase().as_str() {
        "RSA" => qv("RSA", "tls_private_key algorithm RSA", TLS_KEY_URL),
        "ECDSA" => qv("EC", "tls_private_key algorithm ECDSA", TLS_KEY_URL),
        "ED25519" => qv("ED", "tls_private_key algorithm ED25519", TLS_KEY_URL),
        _ => v(
            UNKNOWN,
            None,
            format!("tls_private_key algorithm {alg}: not known to sqan"),
            TLS_KEY_URL,
        ),
    }
}

/// Azure Key Vault key type (EC, EC-HSM, RSA, RSA-HSM, oct, oct-HSM).
pub fn az_kty_class(kty: &str, url: &str) -> Verdict {
    let u = kty.to_ascii_uppercase();
    if u.starts_with("RSA") {
        qv("RSA", format!("Key Vault key type {kty}: RSA"), url)
    } else if u.starts_with("EC") {
        qv(
            "EC",
            format!("Key Vault key type {kty}: elliptic curve"),
            url,
        )
    } else if u.starts_with("OCT") {
        v(
            NA,
            None,
            format!("Key Vault key type {kty}: symmetric"),
            url,
        )
    } else {
        v(
            UNKNOWN,
            None,
            format!("Key Vault key type {kty}: not known to sqan"),
            url,
        )
    }
}

/// Google Cloud KMS CryptoKeyVersionAlgorithm.
pub fn gcp_kms_class(alg: &str) -> Verdict {
    let u = GCP_KMS_URL;
    let r = |w: &str| format!("Cloud KMS algorithm {alg}: {w}");
    if alg.starts_with("RSA_") {
        qv("RSA", r("RSA"), u)
    } else if alg == "EC_SIGN_ED25519" {
        qv("ED", r("Ed25519"), u)
    } else if alg.starts_with("EC_") || alg.starts_with("KEM_ECDH") || alg.starts_with("ECDH") {
        qv("EC", r("elliptic curve"), u)
    } else if alg.starts_with("PQ_") || alg.starts_with("ML_KEM") {
        v(PQ, None, r("post-quantum"), u)
    } else if alg == "KEM_XWING" {
        v(
            UNKNOWN,
            None,
            r("X-Wing; the enum page does not state hybrid or not"),
            u,
        )
    } else if alg.contains("SYMMETRIC") || alg.starts_with("AES_") || alg.starts_with("HMAC_") {
        v(NA, None, r("symmetric"), u)
    } else {
        v(UNKNOWN, None, r("not known to sqan"), u)
    }
}

/// google_compute_ssl_policy.post_quantum_key_exchange
pub fn gcp_pq_class(val: &str) -> Verdict {
    match val.to_ascii_uppercase().as_str() {
        "DEFERRED" => qv("EC", "post_quantum_key_exchange DEFERRED: X25519MLKEM768 disallowed until October 2027, classic key exchange only", GCP_PQ_URL),
        "DEFAULT" | "ENABLED" => v(HYBRID, Some("EC"), format!("post_quantum_key_exchange {val}: X25519MLKEM768 allowed (DEFAULT allows it from October 2026), classic clients still accepted"), GCP_PQ_URL),
        _ => v(UNKNOWN, None, format!("post_quantum_key_exchange {val}: not known to sqan"), GCP_PQ_URL),
    }
}

/// TLS group names as used by nginx/OpenSSL and Azure Front Door.
fn group_kind(g: &str) -> Option<bool> {
    let l = g.trim().to_ascii_lowercase();
    if l.is_empty() {
        return None;
    }
    if l.contains("mlkem") || l.contains("kyber") {
        // pure ML-KEM group names (no classic part) also count as post-quantum
        return Some(true);
    }
    if matches!(
        l.as_str(),
        "x25519"
            | "x448"
            | "prime256v1"
            | "secp256r1"
            | "secp384r1"
            | "secp521r1"
            | "p-256"
            | "p-384"
            | "p-521"
            | "ffdhe2048"
            | "ffdhe3072"
            | "ffdhe4096"
            | "ffdhe6144"
            | "ffdhe8192"
            | "brainpoolp256r1"
            | "brainpoolp384r1"
            | "brainpoolp512r1"
    ) {
        return Some(false);
    }
    None
}

/// A list of TLS groups: all hybrid/PQ -> pq; mixed -> hybrid; classic only -> qv.
pub fn groups_class(groups: &[String], what: &str, url: &str) -> Verdict {
    let mut pq = 0;
    let mut classic = 0;
    let mut unknown = Vec::new();
    let mut alg = "EC";
    for g in groups {
        match group_kind(g) {
            Some(true) => pq += 1,
            Some(false) => {
                classic += 1;
                let l = g.to_ascii_lowercase();
                if (l == "x25519" || l == "x448") && classic == 1 {
                    alg = "ED";
                }
            }
            None => unknown.push(g.clone()),
        }
    }
    let list = groups.join(":");
    if !unknown.is_empty() {
        return v(
            UNKNOWN,
            None,
            format!(
                "{what} {list}: group(s) {} not known to sqan",
                unknown.join(",")
            ),
            url,
        );
    }
    if pq > 0 && classic > 0 {
        v(
            HYBRID,
            Some(alg),
            format!("{what} {list}: post-quantum hybrid groups and classic groups"),
            url,
        )
    } else if pq > 0 {
        v(
            PQ,
            None,
            format!("{what} {list}: post-quantum groups only"),
            url,
        )
    } else if classic > 0 {
        qv(alg, format!("{what} {list}: classic groups only"), url)
    } else {
        v(UNKNOWN, None, format!("{what}: empty group list"), url)
    }
}

/// Azure Front Door serverTlsGroupPolicy (Standard / Enhanced / Custom + groups).
pub fn frontdoor_class(policy: &str, groups: Option<&[String]>) -> Verdict {
    match policy.to_ascii_lowercase().as_str() {
        "standard" => v(HYBRID, Some("EC"), "Front Door TLS key exchange policy Standard: SecP256r1MLKEM768, X25519MLKEM768 plus classic prime256v1, secp384r1, secp521r1", AZ_FD_URL),
        "enhanced" => v(HYBRID, Some("EC"), "Front Door TLS key exchange policy Enhanced: SecP256r1MLKEM768 plus classic prime256v1, secp384r1, secp521r1", AZ_FD_URL),
        "custom" => match groups {
            Some(g) if !g.is_empty() => groups_class(g, "Front Door custom TLS groups", AZ_FD_URL),
            _ => v(UNKNOWN, None, "Front Door TLS key exchange policy Custom without a readable serverTlsGroups list", AZ_FD_URL),
        },
        _ => v(UNKNOWN, None, format!("Front Door TLS key exchange policy {policy}: not known to sqan"), AZ_FD_URL),
    }
}

/// cert-manager privateKey.algorithm
pub fn certmanager_class(alg: &str) -> Verdict {
    match alg.to_ascii_uppercase().as_str() {
        "RSA" => qv("RSA", "cert-manager privateKey.algorithm RSA", CM_URL),
        "ECDSA" => qv("EC", "cert-manager privateKey.algorithm ECDSA", CM_URL),
        "ED25519" => qv("ED", "cert-manager privateKey.algorithm Ed25519", CM_URL),
        _ => v(
            UNKNOWN,
            None,
            format!("cert-manager privateKey.algorithm {alg}: not known to sqan"),
            CM_URL,
        ),
    }
}

/// ingress-nginx ssl-ecdh-curve (colon separated group list, or "auto").
pub fn nginx_curve_class(val: &str) -> Verdict {
    let t = val.trim();
    if t.eq_ignore_ascii_case("auto") {
        return v(UNKNOWN, None, "ssl-ecdh-curve auto: the groups depend on the controller's OpenSSL build, not documented", NGINX_URL);
    }
    let gs: Vec<String> = t
        .split(':')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    groups_class(&gs, "ssl-ecdh-curve", NGINX_URL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifiers() {
        assert_eq!(acm_class("RSA-2048").class, QV);
        assert_eq!(acm_class("EC_secp521r1").alg, Some("EC"));
        assert_eq!(acm_class("XYZ").class, UNKNOWN);
        assert_eq!(kms_class("ML_DSA_87").class, PQ);
        assert_eq!(kms_class("HMAC_512").class, NA);
        assert_eq!(kms_class("NEW_THING").class, UNKNOWN);
        assert_eq!(elb_class(Some("alb"), "nope").class, UNKNOWN);
        assert_eq!(
            elb_class(Some("alb"), "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09").class,
            HYBRID
        );
        assert_eq!(elb_class(None, "ELBSecurityPolicy-2016-08").class, QV);
        let sftp = vec!["SFTP".to_string()];
        let ftps = vec!["FTPS".to_string()];
        assert_eq!(
            transfer_class("TransferSecurityPolicy-2025-03", Some(&ftps)).class,
            UNKNOWN
        );
        assert_eq!(
            transfer_class("TransferSecurityPolicy-2025-03", Some(&sftp)).class,
            HYBRID
        );
        assert_eq!(pem_verdict("garbage", "").class, UNKNOWN);
        assert_eq!(nginx_curve_class("X25519MLKEM768:X25519").class, HYBRID);
        assert_eq!(nginx_curve_class("X25519MLKEM768").class, PQ);
        assert_eq!(nginx_curve_class("secp384r1").class, QV);
        assert_eq!(nginx_curve_class("auto").class, UNKNOWN);
        assert_eq!(ssh_pub_verdict("ssh-ed25519 AAAA x", "").alg, Some("ED"));
        assert_eq!(gcp_pq_class("DEFERRED").class, QV);
        assert_eq!(
            frontdoor_class("Custom", Some(&["X25519MLKEM768".to_string()])).class,
            PQ
        );
    }
}
