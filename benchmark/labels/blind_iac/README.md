# blind_iac: labels for the blind IaC test set

Written 2026-12-06. Corpus: `corpus/blind_iac/` (one folder per case). Labels: `iac_blind.jsonl`, one line per crypto setting.

Classes follow the provider docs as read on 2026-12-06 (GCP `DEFAULT` post-quantum behaviour changed in October 2026; labels assume a date after that).

## Field rules

- `line`: line where the effective value is set. Omitted attribute (`kind: default`): the resource's first line (for ARM JSON resources, the `name` line, because the first line is a bare `{`). Variable/parameter: the line of the value that wins (variable default, locals entry, Parameter `Default`, Helm `values.yaml`). `override`: the tfvars / bicepparam / Pulumi stack config line. Front Door `serverTlsGroups` lists: the first group's line.
- `live: false`: resource not created (`count = 0`, false CloudFormation Condition, Helm `if` false) or decoy text (`kind: negative`).
- `algorithm` for TLS/SSH policies = the classical key-exchange family offered (`EC` for ECDHE groups, `DH` for AWS Transfer SSH KEX lists, which mix diffie-hellman, ecdh and curve25519). `null` for pure PQ and symmetric.
- `kind: negative` = text that mentions an algorithm but configures nothing (comments, descriptions, README example, unused variable).
- Overridden values (variable defaults replaced by tfvars, module defaults replaced by module inputs) carry no label of their own.

## Counts (45 cases, 89 labels)

**By class:** not-applicable 16, pq 5, pq-hybrid-with-classic 12, qv 56

**By kind:** default 13, direct 48, module 2, negative 9, override 5, variable 12

**By live:** False 16, True 73

**By algorithm:** DH 5, EC 38, ED 6, None 21, RSA 19

**By format (labels):** arm-json 3, bicep 6, cloudformation-json 4, cloudformation-yaml 11, helm 2, kubernetes 6, pulumi-python 3, pulumi-typescript 5, terraform 49

**Cases by format:** arm-json 2, bicep 3, cloudformation-json 2, cloudformation-yaml 4, helm 2, kubernetes 3, pulumi-python 2, pulumi-typescript 2, terraform 25

## Cases

| case | format | labels | classes |
| --- | --- | --- | --- |
| 01_tf_kms_signing | terraform | 2 | qv, not-applicable |
| 02_tf_kms_attestation | terraform | 2 | pq, not-applicable |
| 03_tf_kms_token_signer | terraform | 1 | qv |
| 04_tf_kms_license | terraform | 1 | qv |
| 05_tf_kms_signers | terraform | 3 | qv (dead), qv, qv (dead) |
| 06_tf_tls_private_keys | terraform | 3 | qv, qv, qv |
| 07_tf_tls_for_each | terraform | 2 | qv, qv |
| 08_tf_module_key | terraform | 2 | qv, qv |
| 09_tf_alb_public | terraform | 1 | qv |
| 10_tf_alb_listener_api | terraform | 1 | pq-hybrid-with-classic |
| 11_tf_alb_admin_listener | terraform | 1 | qv |
| 12_tf_nlb_tls | terraform | 2 | pq-hybrid-with-classic, qv (dead) |
| 13_tf_acm_certs | terraform | 2 | qv, qv |
| 14_tf_transfer_sftp | terraform | 2 | pq-hybrid-with-classic, qv |
| 15_tf_apigw_domains | terraform | 2 | qv, pq-hybrid-with-classic |
| 16_tf_ec2_key_pairs | terraform | 2 | qv, qv |
| 17_tf_signing_service | terraform | 5 | not-applicable (dead), not-applicable (dead), not-applicable (dead), not-applicable (dead), not-applicable |
| 18_tf_azurerm_key_vault_keys | terraform | 2 | qv, qv |
| 19_tf_azurerm_appgw_policy | terraform | 1 | qv |
| 20_tf_azurerm_vm_ssh | terraform | 1 | qv |
| 21_tf_gcp_ssl_policies | terraform | 3 | qv, pq-hybrid-with-classic, pq-hybrid-with-classic |
| 22_tf_gcp_kms_keys | terraform | 4 | qv, pq, qv (dead), not-applicable |
| 23_tf_gcp_artifact_signer | terraform | 1 | qv |
| 24_k8s_cert_manager | kubernetes | 3 | qv, qv, qv |
| 25_helm_cert_values | helm | 1 | qv |
| 26_helm_status_page | helm | 1 | qv (dead) |
| 27_k8s_ingress_nginx_cm | kubernetes | 1 | qv |
| 28_k8s_signer | kubernetes | 2 | not-applicable (dead), not-applicable (dead) |
| 29_cfn_kms_yaml | cloudformation-yaml | 3 | qv, not-applicable, pq |
| 30_cfn_alb_json | cloudformation-json | 2 | pq-hybrid-with-classic, qv |
| 31_cfn_acm_certs | cloudformation-yaml | 2 | qv (dead), qv |
| 32_cfn_transfer_json | cloudformation-json | 2 | pq-hybrid-with-classic, qv |
| 33_cfn_keypair_apigw | cloudformation-yaml | 3 | qv, qv, pq-hybrid-with-classic |
| 34_cfn_tokens | cloudformation-yaml | 3 | not-applicable (dead), not-applicable (dead), not-applicable |
| 35_bicep_key_vault_keys | bicep | 2 | qv, qv |
| 36_bicep_frontdoor | bicep | 3 | pq-hybrid-with-classic, pq, qv |
| 37_arm_appgw_json | arm-json | 2 | qv, qv |
| 38_arm_frontdoor | arm-json | 1 | pq-hybrid-with-classic |
| 39_bicep_portal_domain | bicep | 1 | qv |
| 40_pulumi_ts_aws | pulumi-typescript | 3 | qv, pq-hybrid-with-classic, qv |
| 41_pulumi_py_gcp | pulumi-python | 2 | qv, pq |
| 42_pulumi_ts_azure | pulumi-typescript | 2 | not-applicable (dead), qv |
| 43_pulumi_py_sftp | pulumi-python | 1 | qv |
| 44_tf_test_ca | terraform | 2 | qv (dead), not-applicable |
| 45_tf_gcp_storefront | terraform | 1 | qv |

## Sources opened

AWS: KMS CreateKey API and CloudFormation AWS::KMS::Key (key specs incl. ML_DSA_*, ML_KEM_*; default SYMMETRIC_DEFAULT); CloudFormation ACM Certificate (KeyAlgorithm default RSA_2048); CloudFormation EC2 KeyPair (KeyType default rsa); EC2 key pair guide (RSA, ED25519); CloudFormation ApiGateway DomainName; ALB/NLB describe-ssl-policies (snapshot + `sqan-rs/docs-snapshots/elb_policies.json`; default ELBSecurityPolicy-2016-08 outside the console); API Gateway security policy list (snapshot); Transfer Family security policies (snapshot; CloudFormation default 2018-11).

Terraform provider docs (read from the provider repos' `website/docs` / `docs` sources that the Registry renders): aws_kms_key, aws_acm_certificate, aws_lb_listener (ssl_policy default ELBSecurityPolicy-2016-08), aws_transfer_server (default TransferSecurityPolicy-2018-11), aws_api_gateway_domain_name, aws_key_pair, tls_private_key (ecdsa_curve default P224, rsa_bits default 2048), azurerm_key_vault_key (EC curve API default P-256), azurerm_application_gateway, azurerm_linux_virtual_machine, google_compute_ssl_policy (post_quantum_key_exchange semantics), google_kms_crypto_key.

Azure: Front Door TLS key exchange policy (Standard default; groups per policy); ARM/Bicep reference for Microsoft.Cdn/profiles/customDomains 2026-10-01 and Microsoft.KeyVault/vaults/keys; Application Gateway TLS policy overview (default by API version; no PQ groups listed).

GCP: CryptoKeyVersionAlgorithm enum. cert-manager API reference (privateKey algorithm/size). ingress-nginx ConfigMap doc (ssl-ecdh-curve). Pulumi Registry pages for aws.kms.Key, aws.lb.Listener, gcp.compute.SSLPolicy, azure-native.keyvault.Key, tls.PrivateKey, aws.acm.Certificate (argument names).

## Left out (could not verify, or ambiguous)

- CloudFront viewer security policies: the CloudFront page says CloudFront supports X25519MLKEM768 / SecP256r1MLKEM768 with TLS 1.3 but does not say per policy; a classic-only CloudFront policy could not be established, so no CloudFront case.
- cert-manager Certificate with `privateKey` omitted: the default algorithm is not stated in the pages opened (only size defaults once an algorithm is set). Not used.
- ingress-nginx `ssl-ecdh-curve` default `auto`: what groups `auto` offers depends on the OpenSSL build; not used. Only the explicit `secp384r1` value is labeled.
- GCP `KEM_XWING` (X-Wing hybrid KEM): neither `pq` nor `pq-hybrid-with-classic` fits cleanly; not used.
- Terraform `aws_kms_key` doc does not list ML_KEM_* specs (CloudFormation and the KMS API do); ML-KEM is only used in the CloudFormation case.
- Azure App Service opportunistic X25519MLKEM768 (no setting; per-region rollout unknown): not used.

## Labels that rest on an inference (stated in their `note`)

- API Gateway `TLS_1_2` labeled `qv`: the page says policies with `PQ` in the name use PQC hybrid key exchange; it gives no per-policy groups table.
- Application Gateway policies labeled `qv`: the overview lists cipher suites only and no post-quantum groups for any policy.
- Case 43 (Pulumi config): the label assumes the `prod` stack (the only stack file); another stack would use the in-code fallback `TransferSecurityPolicy-2025-03` (hybrid).
- SSH public keys in cases 16 and 20 were generated with ssh-keygen for this corpus (private halves never used).
