"""Dev case: Pulumi Python program."""
import pulumi
import pulumi_aws as aws
from pulumi_gcp import compute

policy = compute.SSLPolicy(
    "modern",
    profile="MODERN",
    post_quantum_key_exchange="ENABLED",
)

cert = aws.acm.Certificate("web", domain_name="www.example.com", validation_method="DNS")

cdn = aws.cloudfront.Distribution(
    "cdn",
    enabled=True,
    viewer_certificate=aws.cloudfront.DistributionViewerCertificateArgs(
        cloudfront_default_certificate=True,
    ),
)
