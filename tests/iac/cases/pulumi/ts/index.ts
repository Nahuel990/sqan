import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";
import * as tls from "@pulumi/tls";

// TODO: move the signing key off RSA
const SIGNING_SPEC = "RSA_4096";

const signing = new aws.kms.Key("signing", {
    customerMasterKeySpec: SIGNING_SPEC,
    keyUsage: "SIGN_VERIFY",
});

const data = new aws.kms.Key("data", {
    description: `data key for ${pulumi.getStack()}`,
});

const listener = new aws.lb.Listener("web", {
    loadBalancerArn: "arn",
    port: 443,
    protocol: "HTTPS",
    sslPolicy: "ELBSecurityPolicy-TLS13-1-2-2021-06",
    defaultActions: [{ type: "forward", targetGroupArn: "tg" }],
});

const key = new tls.PrivateKey("bot", { algorithm: "RSA", rsaBits: 3072 });
