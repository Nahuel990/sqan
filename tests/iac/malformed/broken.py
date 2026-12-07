import pulumi_aws as aws
aws.kms.Key("k", customer_master_key_spec=(
