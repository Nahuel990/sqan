"""GCP edge: SSL policies and a signing key."""
import pulumi
import pulumi_gcp as gcp

# Older kiosks cannot do ML-KEM yet, so this policy holds it back.
kiosk_policy = gcp.compute.SSLPolicy(
    "kiosk-policy",
    profile="COMPATIBLE",
    min_tls_version="TLS_1_2",
    post_quantum_key_exchange="DEFERRED",
)

ring = gcp.kms.KeyRing("signing", location="global")

firmware_key = gcp.kms.CryptoKey(
    "firmware-signer",
    key_ring=ring.id,
    purpose="ASYMMETRIC_SIGN",
    version_template={
        "algorithm": "PQ_SIGN_ML_DSA_65",
    },
)

pulumi.export("policy", kiosk_policy.self_link)
pulumi.export("firmware_key", firmware_key.id)
