import pulumi
import pulumi_aws as aws

cfg = pulumi.Config()
policy = cfg.get("securityPolicy") or "TransferSecurityPolicy-2025-03"

server = aws.transfer.Server(
    "ingest",
    identity_provider_type="SERVICE_MANAGED",
    protocols=["SFTP"],
    security_policy_name=policy,
)

pulumi.export("server_id", server.id)
