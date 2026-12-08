//! Resource rules: which attribute of which resource type holds a crypto setting, how it is
//! classified, and which defaults apply. A default is applied only when the provider's documentation
//! states it (the source URL is attached to every finding); otherwise the finding is `unknown`.

use super::classify::*;
use super::model::{Fe, Finding, Node, Origin, Res, Val};

/// What happens when the attribute is not set.
enum Def {
    /// documented default value + where it is documented
    Doc(&'static str, &'static str),
    /// emit `unknown` with this reason
    Unknown(String),
    /// emit nothing
    Skip,
}

struct Em<'a> {
    res: &'a Res,
    out: &'a mut Vec<Finding>,
}

fn res_origin(r: &Res) -> Origin {
    Origin {
        file: r.file.clone(),
        line: r.line,
        kind: "default",
    }
}

fn present(n: Option<&Node>) -> Option<&Node> {
    n.filter(|x| !matches!(x.v, Val::Null))
}

fn texts(n: Option<&Node>) -> Option<Vec<String>> {
    let n = present(n)?;
    match &n.v {
        Val::List(l) => l.iter().map(|x| x.text()).collect(),
        Val::Str(s) => Some(vec![s.clone()]),
        _ => None,
    }
}

impl Em<'_> {
    fn put(&mut self, o: &Origin, attr: &str, value: &str, vd: Verdict) {
        self.out.push(Finding {
            file: o.file.to_string(),
            line: o.line,
            resource: self.res.name.clone(),
            attribute: attr.to_string(),
            value: value.to_string(),
            class: vd.class,
            algorithm: vd.alg,
            kind: o.kind,
            reason: vd.reason,
            source_url: vd.url,
            provider: String::new(),
        });
    }

    fn unres(&mut self, attr: &str, n: &Node, url: &str) {
        let why = match &n.v {
            Val::Unres(u) => format!("value not resolvable from the files: {u}"),
            _ => "value is not a single string".to_string(),
        };
        self.put(&n.o, attr, "", v(UNKNOWN, None, why, url));
    }

    fn default(&mut self, attr: &str, f: &dyn Fn(&str) -> Verdict, def: Def, url: &str) {
        let o = res_origin(self.res);
        match def {
            Def::Doc(val, src) => {
                let mut vd = f(val);
                vd.reason = format!("not set; documented default {val} ({src}). {}", vd.reason);
                self.put(&o, attr, val, vd);
            }
            Def::Unknown(why) => self.put(&o, attr, "", v(UNKNOWN, None, why, url)),
            Def::Skip => {}
        }
    }

    /// A scalar attribute classified by `f`.
    fn val(
        &mut self,
        attr: &str,
        n: Option<&Node>,
        f: &dyn Fn(&str) -> Verdict,
        def: Def,
        url: &str,
    ) {
        match present(n) {
            Some(n) => match (&n.v, n.text()) {
                (_, Some(t)) => {
                    let vd = f(&t);
                    self.put(&n.o, attr, &t, vd);
                }
                (Val::Maybe(alts), None) => {
                    let mut any = false;
                    for (cond, a) in alts {
                        if let Some(t) = a.text() {
                            let mut vd = f(&t);
                            vd.reason = format!(
                                "used when {cond}; that is not resolvable from the files. {}",
                                vd.reason
                            );
                            self.put(&a.o, attr, &t, vd);
                            any = true;
                        }
                    }
                    if !any {
                        self.unres(
                            attr,
                            &Node::new(Val::Unres("conditional value".into()), n.o.clone()),
                            url,
                        );
                    }
                }
                (_, None) => self.unres(attr, n, url),
            },
            None => self.default(attr, f, def, url),
        }
    }

    /// A PEM attribute (certificate, key, CSR) or a reference to a tls_* key.
    fn pem(&mut self, attr: &str, n: Option<&Node>, url: &str) {
        let Some(n) = present(n) else { return };
        match &n.v {
            Val::Unres(u) if u.starts_with("@key:") => self.keyref(attr, n, u),
            _ => match n.text() {
                Some(t) => {
                    let vd = pem_verdict(&t, url);
                    let shown = match vd.alg {
                        Some(a) => format!("PEM ({a})"),
                        None => "PEM".to_string(),
                    };
                    self.put(&n.o, attr, &shown, vd);
                }
                None => self.unres(attr, n, url),
            },
        }
    }

    fn keyref(&mut self, attr: &str, n: &Node, u: &str) {
        let mut it = u.trim_start_matches("@key:").splitn(2, ':');
        let alg = it.next().unwrap_or("").to_string();
        let what = it.next().unwrap_or("").to_string();
        let mut vd = tls_key_class(&alg);
        vd.reason = format!("key from {what}: {}", vd.reason);
        self.put(&n.o, attr, &what, vd);
    }

    /// An OpenSSH public key attribute.
    fn ssh(&mut self, attr: &str, n: Option<&Node>, url: &str) {
        let Some(n) = present(n) else { return };
        match &n.v {
            Val::Unres(u) if u.starts_with("@key:") => self.keyref(attr, n, u),
            _ => match n.text() {
                Some(t) => {
                    let vd = ssh_pub_verdict(&t, url);
                    let shown = t
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(40)
                        .collect::<String>();
                    self.put(&n.o, attr, &shown, vd);
                }
                None => self.unres(attr, n, url),
            },
        }
    }
}

const TF_LB: &str = "Terraform aws_lb_listener doc and ELB guide (default for the CLI, CloudFormation, CDK and other non-console methods)";

fn tf_rules(e: &mut Em, b: &Node, fe: Fe) {
    let tf = fe == Fe::Terraform;
    let typ = e.res.typ.clone();
    match typ.as_str() {
        "aws_kms_key" => e.val("customer_master_key_spec", b.get("customer_master_key_spec"), &kms_class, Def::Doc("SYMMETRIC_DEFAULT", "KMS CreateKey / Terraform aws_kms_key doc"), TF_KMS_URL),
        "aws_acm_certificate" => {
            if present(b.get("certificate_body")).is_some() {
                e.pem("certificate_body", b.get("certificate_body"), ACM_URL);
            } else if present(b.get("private_key")).is_some() {
                e.pem("private_key", b.get("private_key"), ACM_URL);
            } else if present(b.get("domain_name")).is_some() || present(b.get("key_algorithm")).is_some() {
                e.val("key_algorithm", b.get("key_algorithm"), &acm_class, Def::Doc("RSA", "ACM RequestCertificate: \"RSA is the default key algorithm for ACM certificates\""), ACM_URL);
            }
        }
        "aws_acmpca_certificate_authority" => e.val(
            "certificate_authority_configuration.key_algorithm",
            b.path(&["certificate_authority_configuration", "key_algorithm"]),
            &acmpca_class,
            Def::Unknown("required attribute certificate_authority_configuration.key_algorithm not found".into()),
            ACMPCA_URL,
        ),
        "aws_lb_listener" | "aws_alb_listener" => {
            let proto = present(b.get("protocol"));
            let pt = proto.and_then(|p| p.text()).map(|s| s.to_ascii_uppercase());
            let lb = match pt.as_deref() {
                Some("HTTPS") => Some("alb"),
                Some("TLS") => Some("nlb"),
                _ => None,
            };
            let tls = lb.is_some() || present(b.get("ssl_policy")).is_some() || (proto.is_some_and(|p| p.is_unres()) && present(b.get("certificate_arn")).is_some());
            if tls {
                e.val("ssl_policy", b.get("ssl_policy"), &|p| elb_class(lb, p), Def::Doc("ELBSecurityPolicy-2016-08", TF_LB), if lb == Some("nlb") { NLB_URL } else { ALB_URL });
            }
        }
        "aws_cloudfront_distribution" => {
            let def = if tf { Def::Doc("TLSv1", "Terraform aws_cloudfront_distribution doc: \"Default: TLSv1\"") } else { Def::Unknown("not set; a default for this front end is not documented in docs-snapshots".into()) };
            e.val("viewer_certificate.minimum_protocol_version", b.path(&["viewer_certificate", "minimum_protocol_version"]), &cloudfront_class, def, TF_CF_URL);
        }
        "aws_api_gateway_domain_name" => e.val("security_policy", b.get("security_policy"), &apigw_class, Def::Unknown("not set; the Terraform doc states no default (docs-snapshots/IAC_NOTES.md)".into()), APIGW_URL),
        "aws_apigatewayv2_domain_name" => {
            for c in present(b.get("domain_name_configuration")).map(|n| n.items()).unwrap_or(&[]) {
                e.val("domain_name_configuration.security_policy", c.get("security_policy"), &apigw_class, Def::Unknown("required attribute domain_name_configuration.security_policy not found".into()), APIGW_URL);
            }
        }
        "aws_transfer_server" => {
            let protos = match texts(b.get("protocols")) {
                Some(p) => Some(p),
                None if tf && present(b.get("protocols")).is_none() => Some(vec!["SFTP".to_string()]),
                None => None,
            };
            e.val(
                "security_policy_name",
                b.get("security_policy_name"),
                &|p| transfer_class(p, protos.as_deref()),
                Def::Unknown("not set; Terraform doc says TransferSecurityPolicy-2018-11, the AWS API/console default is 2024-01; effective default not verified".into()),
                TF_TRANSFER_URL,
            );
        }
        "aws_key_pair" => e.ssh("public_key", b.get("public_key"), "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/key_pair"),
        "aws_iam_server_certificate" => e.pem("certificate_body", b.get("certificate_body"), "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_server_certificate"),
        "aws_iot_certificate" => {
            let url = "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iot_certificate";
            if present(b.get("certificate_pem")).is_some() {
                e.pem("certificate_pem", b.get("certificate_pem"), url);
            } else if present(b.get("csr")).is_some() {
                e.pem("csr", b.get("csr"), url);
            } else {
                e.default("csr", &|_| v(UNKNOWN, None, "", url), Def::Unknown("no csr or certificate_pem: AWS generates the key pair; its key type is not in docs-snapshots".into()), url);
            }
        }
        "tls_private_key" => e.val("algorithm", b.get("algorithm"), &tls_key_class, Def::Unknown("required attribute algorithm not found".into()), TLS_KEY_URL),
        "tls_self_signed_cert" | "tls_cert_request" => e.pem("private_key_pem", b.get("private_key_pem"), TLS_KEY_URL),
        "tls_locally_signed_cert" => e.pem("cert_request_pem", b.get("cert_request_pem"), TLS_KEY_URL),
        "azurerm_key_vault_key" => e.val("key_type", b.get("key_type"), &|k| az_kty_class(k, AZ_KV_KEY_URL), Def::Unknown("required attribute key_type not found".into()), AZ_KV_KEY_URL),
        "azurerm_key_vault_certificate" => {
            let kp = b.path(&["certificate_policy", "key_properties"]);
            if kp.is_some() {
                e.val("certificate_policy.key_properties.key_type", kp.and_then(|k| k.get("key_type")), &|k| az_kty_class(k, AZ_KV_CERT_URL), Def::Unknown("key_properties.key_type not found".into()), AZ_KV_CERT_URL);
            } else if let Some(c) = present(b.path(&["certificate", "contents"])) {
                e.unres("certificate.contents", &Node { v: Val::Unres("imported certificate contents (PFX/PEM in base64) are not decoded".into()), o: c.o.clone() }, AZ_KV_CERT_URL);
            }
        }
        "azurerm_cdn_frontdoor_custom_domain" => e.default(
            "tls.server_tls_group_policy",
            &|p| frontdoor_class(p, None),
            Def::Doc("Standard", "the azurerm provider has no key exchange group attribute; Azure Front Door: \"Custom domains use Standard unless you select another policy\""),
            AZ_FD_URL,
        ),
        "azurerm_application_gateway" => {
            let agw = |what: &str| v(QV, Some("EC"), format!("Application Gateway {what}: the documented SSL policies (AppGwSslPolicy*, Custom, CustomV2) offer no post-quantum key exchange"), AZ_AGW_URL);
            if let Some(sp) = present(b.get("ssl_policy")) {
                let first = sp.items().first().unwrap_or(sp);
                let name = first.get("policy_name").and_then(|x| x.text()).or_else(|| first.get("policy_type").and_then(|x| x.text())).unwrap_or_default();
                let what = if name.is_empty() { "ssl_policy (policy name not resolvable from the files)".to_string() } else { format!("ssl_policy {name}") };
                e.put(&first.o, "ssl_policy", &name, agw(&what));
            } else if present(b.get("http_listener")).map(|l| l.items().iter().any(|x| x.get("protocol").and_then(|p| p.text()).is_some_and(|p| p.eq_ignore_ascii_case("https")))).unwrap_or(false) {
                let o = res_origin(e.res);
                e.put(&o, "ssl_policy", "", agw("HTTPS listener without ssl_policy"));
            }
        }
        "azurerm_ssh_public_key" => e.ssh("public_key", b.get("public_key"), "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/ssh_public_key"),
        "azurerm_linux_virtual_machine" | "azurerm_linux_virtual_machine_scale_set" => {
            for k in present(b.get("admin_ssh_key")).map(|n| n.items()).unwrap_or(&[]) {
                e.ssh("admin_ssh_key.public_key", k.get("public_key"), "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/linux_virtual_machine");
            }
        }
        "google_kms_crypto_key" => {
            let alg = b.path(&["version_template", "algorithm"]);
            if present(alg).is_some() {
                e.val("version_template.algorithm", alg, &gcp_kms_class, Def::Skip, GCP_KMS_URL);
            } else {
                let def = if tf { Def::Doc("ENCRYPT_DECRYPT", "Terraform google_kms_crypto_key doc: purpose default ENCRYPT_DECRYPT") } else { Def::Unknown("not set; a default for this front end is not documented in docs-snapshots".into()) };
                e.val(
                    "purpose",
                    b.get("purpose"),
                    &|p| if p == "ENCRYPT_DECRYPT" { v(NA, None, "Cloud KMS purpose ENCRYPT_DECRYPT: symmetric key", GCP_KMS_URL) } else { v(UNKNOWN, None, format!("Cloud KMS purpose {p} without version_template.algorithm: algorithm not set in the files"), GCP_KMS_URL) },
                    def,
                    GCP_KMS_URL,
                );
            }
        }
        "google_compute_ssl_policy" | "google_compute_region_ssl_policy" => e.val(
            "post_quantum_key_exchange",
            b.get("post_quantum_key_exchange"),
            &gcp_pq_class,
            Def::Doc("DEFAULT", "Google Cloud post-quantum TLS doc: X25519MLKEM768 enabled by default since October 2026"),
            GCP_PQ_URL,
        ),
        "google_dns_managed_zone" => {
            let Some(dc) = present(b.get("dnssec_config")) else { return };
            let state = present(dc.get("state"));
            let st = state.and_then(|x| x.text()).map(|x| x.to_ascii_lowercase());
            if st.as_deref() == Some("off") {
                return;
            }
            let note = match (&st, state) {
                (Some(_), _) => String::new(),
                (None, Some(_)) => " Applies when dnssec_config.state is on or transfer; the state is not resolvable from the files.".into(),
                (None, None) => " dnssec_config.state is not set.".into(),
            };
            let cls = |a: &str| {
                let mut vd = dnssec_alg_class(a);
                vd.reason.push_str(&note);
                vd
            };
            let specs = present(dc.get("default_key_specs")).map(|n| n.items().to_vec()).unwrap_or_default();
            if specs.is_empty() {
                if matches!(st.as_deref(), Some("on") | Some("transfer")) {
                    e.default("dnssec_config.default_key_specs.algorithm", &cls, Def::Unknown("DNSSEC on without default_key_specs: Cloud DNS picks the algorithm; the provider schema documents no default".into()), GCP_DNS_URL);
                }
                return;
            }
            for k in &specs {
                e.val("dnssec_config.default_key_specs.algorithm", k.get("algorithm"), &cls, Def::Unknown("default_key_specs without algorithm: the provider schema documents no default".into()), GCP_DNS_URL);
            }
        }
        "@module_input" => module_input_rules(e, b, ""),
        "google_certificate_manager_certificate" => e.pem("self_managed.pem_certificate", b.path(&["self_managed", "pem_certificate"]), "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/certificate_manager_certificate"),
        "google_compute_ssl_certificate" | "google_compute_region_ssl_certificate" => e.pem("certificate", b.get("certificate"), "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_ssl_certificate"),
        _ => {}
    }
}

/// Inputs passed to a module that sqan does not read (registry, git, ...). A value is reported only
/// when it is, by itself, a crypto identifier whose meaning does not depend on where it is used.
fn module_input_rules(e: &mut Em, n: &Node, path: &str) {
    match &n.v {
        Val::Map(m) => {
            for (k, v) in m {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                module_input_rules(e, v, &p);
            }
        }
        Val::List(l) => {
            for v in l {
                module_input_rules(e, v, path);
            }
        }
        Val::Str(t) => {
            let Some(vd) = crypto_identifier(t) else {
                return;
            };
            let mut vd = vd;
            vd.reason = format!(
                "value passed to a module sqan does not read; classified by the value itself. {}",
                vd.reason
            );
            e.put(&n.o, path, t, vd);
        }
        _ => {}
    }
}

/// Values that name one crypto setting on their own (KMS key specs, ELB policy names, Cloud KMS
/// algorithms, DNSSEC algorithms). Anything else returns None.
fn crypto_identifier(t: &str) -> Option<Verdict> {
    if t.is_empty()
        || !t
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return None;
    }
    let kms = t.starts_with("RSA_") && t[4..].bytes().all(|c| c.is_ascii_digit())
        || t.starts_with("ECC_NIST_P")
        || t == "ECC_SECG_P256K1"
        || t.starts_with("ML_DSA_");
    if kms {
        return Some(kms_class(t));
    }
    if t.starts_with("ELBSecurityPolicy-") {
        return Some(elb_class(None, t));
    }
    let gcp = ["RSA_SIGN_", "RSA_DECRYPT_", "EC_SIGN_", "PQ_SIGN_"];
    if gcp.iter().any(|p| t.starts_with(p)) {
        return Some(gcp_kms_class(t));
    }
    if matches!(
        t,
        "rsasha1" | "rsasha256" | "rsasha512" | "ecdsap256sha256" | "ecdsap384sha384"
    ) {
        return Some(dnssec_alg_class(t));
    }
    None
}

fn ec2_type_class(t: &str) -> Verdict {
    match t.to_ascii_lowercase().as_str() {
        "rsa" => v(QV, Some("RSA"), "EC2 KeyType rsa: RSA key pair", EC2_KP_URL),
        "ed25519" => v(
            QV,
            Some("ED"),
            "EC2 KeyType ed25519: Ed25519 key pair",
            EC2_KP_URL,
        ),
        _ => v(
            UNKNOWN,
            None,
            format!("EC2 KeyType {t}: not known to sqan"),
            EC2_KP_URL,
        ),
    }
}

fn cfn_rules(e: &mut Em, p: &Node) {
    let typ = e.res.typ.clone();
    let cfn_none = || Def::Unknown("not set; the CloudFormation doc copy states no default".into());
    match typ.as_str() {
        "AWS::KMS::Key" => e.val("KeySpec", p.get("KeySpec"), &kms_class, Def::Doc("SYMMETRIC_DEFAULT", "CloudFormation AWS::KMS::Key: \"The default value, SYMMETRIC_DEFAULT\""), KMS_URL),
        "AWS::CertificateManager::Certificate" => e.val("KeyAlgorithm", p.get("KeyAlgorithm"), &acm_class, Def::Doc("RSA", "CloudFormation AWS::CertificateManager::Certificate: \"RSA is the default key algorithm for ACM certificates\""), ACM_URL),
        "AWS::ElasticLoadBalancingV2::Listener" => {
            let pt = present(p.get("Protocol")).and_then(|x| x.text()).map(|s| s.to_ascii_uppercase());
            let lb = match pt.as_deref() {
                Some("HTTPS") => Some("alb"),
                Some("TLS") => Some("nlb"),
                _ => None,
            };
            if lb.is_some() || present(p.get("SslPolicy")).is_some() {
                e.val("SslPolicy", p.get("SslPolicy"), &|x| elb_class(lb, x), Def::Doc("ELBSecurityPolicy-2016-08", "ELB guide: default for CloudFormation and other non-console methods"), if lb == Some("nlb") { NLB_URL } else { ALB_URL });
            }
        }
        "AWS::CloudFront::Distribution" => e.val("DistributionConfig.ViewerCertificate.MinimumProtocolVersion", p.path(&["DistributionConfig", "ViewerCertificate", "MinimumProtocolVersion"]), &cloudfront_class, cfn_none(), CF_URL),
        "AWS::ApiGateway::DomainName" => e.val("SecurityPolicy", p.get("SecurityPolicy"), &apigw_class, cfn_none(), APIGW_URL),
        "AWS::ApiGatewayV2::DomainName" => {
            for c in present(p.get("DomainNameConfigurations")).map(|n| n.items()).unwrap_or(&[]) {
                e.val("DomainNameConfigurations.SecurityPolicy", c.get("SecurityPolicy"), &apigw_class, cfn_none(), APIGW_URL);
            }
        }
        "AWS::Transfer::Server" => {
            let protos = texts(p.get("Protocols"));
            e.val("SecurityPolicyName", p.get("SecurityPolicyName"), &|x| transfer_class(x, protos.as_deref()), Def::Unknown("not set; the CloudFormation doc copy states no default (Terraform doc: 2018-11, AWS API/console: 2024-01)".into()), TRANSFER_URL);
        }
        "AWS::EC2::KeyPair" => {
            if present(p.get("PublicKeyMaterial")).is_some() {
                e.ssh("PublicKeyMaterial", p.get("PublicKeyMaterial"), EC2_KP_URL);
            } else {
                e.val("KeyType", p.get("KeyType"), &ec2_type_class, Def::Doc("rsa", "CloudFormation AWS::EC2::KeyPair: \"Default: rsa\""), EC2_KP_URL);
            }
        }
        "AWS::IAM::ServerCertificate" => e.pem("CertificateBody", p.get("CertificateBody"), "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iam-servercertificate.html"),
        "AWS::ACMPCA::CertificateAuthority" => e.val("KeyAlgorithm", p.get("KeyAlgorithm"), &acmpca_class, Def::Unknown("required property KeyAlgorithm not found".into()), ACMPCA_URL),
        _ => {}
    }
}

fn arm_rules(e: &mut Em, r: &Node) {
    let typ = e.res.typ.clone();
    let p = r.get_ci("properties");
    let pg = |k: &str| p.and_then(|x| x.get_ci(k));
    match typ.as_str() {
        "microsoft.keyvault/vaults/keys" => {
            let curve_set = present(pg("curveName")).is_some();
            e.val(
                "properties.kty",
                pg("kty"),
                &|k| {
                    let mut vd = az_kty_class(k, ARM_KEY_URL);
                    if k.to_ascii_uppercase().starts_with("EC") && !curve_set {
                        vd.reason
                            .push_str(" (curveName not set; documented default P-256)");
                    }
                    vd
                },
                Def::Unknown("properties.kty not set".into()),
                ARM_KEY_URL,
            );
        }
        "microsoft.cdn/profiles/customdomains" => {
            let tls = pg("tlsSettings");
            let groups = texts(tls.and_then(|t| t.get_ci("serverTlsGroups")));
            e.val(
                "properties.tlsSettings.serverTlsGroupPolicy",
                tls.and_then(|t| t.get_ci("serverTlsGroupPolicy")),
                &|x| frontdoor_class(x, groups.as_deref()),
                Def::Doc("Standard", "Azure Front Door: \"Custom domains use Standard unless you select another policy\""),
                AZ_FD_URL,
            );
        }
        "microsoft.network/applicationgateways" => {
            let agw = |what: &str| {
                v(QV, Some("EC"), format!("Application Gateway {what}: the documented SSL policies offer no post-quantum key exchange"), AZ_AGW_URL)
            };
            if let Some(sp) = present(pg("sslPolicy")) {
                let name = sp
                    .get_ci("policyName")
                    .and_then(|x| x.text())
                    .or_else(|| sp.get_ci("policyType").and_then(|x| x.text()))
                    .unwrap_or_else(|| "sslPolicy".into());
                e.put(
                    &sp.o,
                    "properties.sslPolicy",
                    &name,
                    agw(&format!("sslPolicy {name}")),
                );
            } else if present(pg("httpListeners"))
                .map(|l| {
                    l.items().iter().any(|x| {
                        x.path(&["properties", "protocol"])
                            .and_then(|p| p.text())
                            .is_some_and(|p| p.eq_ignore_ascii_case("https"))
                    })
                })
                .unwrap_or(false)
            {
                let o = res_origin(e.res);
                e.put(
                    &o,
                    "properties.sslPolicy",
                    "",
                    agw("HTTPS listener without sslPolicy"),
                );
            }
        }
        "microsoft.compute/sshpublickeys" => e.ssh(
            "properties.publicKey",
            pg("publicKey"),
            "https://learn.microsoft.com/en-us/rest/api/compute/ssh-public-keys",
        ),
        "microsoft.compute/virtualmachines" | "microsoft.compute/virtualmachinescalesets" => {
            let os = pg("osProfile")
                .or_else(|| pg("virtualMachineProfile").and_then(|v| v.get_ci("osProfile")));
            let keys = os
                .and_then(|o| o.get_ci("linuxConfiguration"))
                .and_then(|l| l.get_ci("ssh"))
                .and_then(|s| s.get_ci("publicKeys"));
            for k in present(keys).map(|n| n.items()).unwrap_or(&[]) {
                e.ssh("osProfile.linuxConfiguration.ssh.publicKeys.keyData", k.get_ci("keyData"), "https://learn.microsoft.com/en-us/azure/templates/microsoft.compute/virtualmachines");
            }
        }
        _ => {}
    }
}

/// ingress-nginx settings map (ConfigMap data or the chart's controller.config values).
fn nginx_rules(e: &mut Em, data: &Node, prefix: &str) {
    let curve = present(data.get("ssl-ecdh-curve"));
    let protos = present(data.get("ssl-protocols"));
    if let Some(p) = protos {
        if let Some(t) = p.text() {
            if !t
                .split_whitespace()
                .any(|x| x.eq_ignore_ascii_case("TLSv1.3"))
            {
                e.put(&p.o, &format!("{prefix}ssl-protocols"), &t, v(QV, Some("EC"), format!("ssl-protocols {t}: no TLSv1.3, so no post-quantum key exchange group can be negotiated"), NGINX_URL));
                return;
            }
        }
    }
    match curve {
        Some(c) => e.val(
            &format!("{prefix}ssl-ecdh-curve"),
            Some(c),
            &nginx_curve_class,
            Def::Skip,
            NGINX_URL,
        ),
        None => {
            if protos.is_some() || present(data.get("ssl-ciphers")).is_some() {
                e.default(&format!("{prefix}ssl-ecdh-curve"), &nginx_curve_class, Def::Unknown("ssl-ecdh-curve not set (default auto): the groups depend on the controller's OpenSSL build, not documented".into()), NGINX_URL);
            }
        }
    }
}

fn k8s_rules(e: &mut Em, d: &Node) {
    let typ = e.res.typ.clone();
    match typ.as_str() {
        "Certificate" => {
            let pk = d.path(&["spec", "privateKey"]);
            e.val("spec.privateKey.algorithm", pk.and_then(|p| p.get("algorithm")), &certmanager_class, Def::Unknown("spec.privateKey.algorithm not set; the cert-manager API reference does not document its default".into()), CM_URL);
        }
        "ConfigMap" => {
            if let Some(data) = present(d.get("data")) {
                nginx_rules(e, data, "data.");
            }
        }
        "ingress-nginx-values" => {
            if let Some(cfg) = present(d.path(&["controller", "config"])) {
                nginx_rules(e, cfg, "controller.config.");
            }
        }
        _ => {}
    }
}

pub fn classify(r: &Res, out: &mut Vec<Finding>) {
    let mut e = Em { res: r, out };
    let b = r.body.clone();
    match r.fe {
        Fe::Terraform | Fe::Pulumi => tf_rules(&mut e, &b, r.fe),
        Fe::Cfn => cfn_rules(&mut e, &b),
        Fe::Arm | Fe::Bicep => arm_rules(&mut e, &b),
        Fe::K8s | Fe::Helm => k8s_rules(&mut e, &b),
    }
}
