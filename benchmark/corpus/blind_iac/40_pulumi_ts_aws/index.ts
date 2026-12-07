import * as aws from "@pulumi/aws";
import * as tls from "@pulumi/tls";

const receiptKey = new aws.kms.Key("receipt-signer", {
    description: "Receipt signatures",
    customerMasterKeySpec: "RSA_2048",
    keyUsage: "SIGN_VERIFY",
});

const listener = new aws.lb.Listener("https", {
    loadBalancerArn: "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/edge/0123456789abcdef",
    port: 443,
    protocol: "HTTPS",
    sslPolicy: "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
    certificateArn: "arn:aws:acm:eu-west-1:111122223333:certificate/11111111-2222-3333-4444-555555555555",
    defaultActions: [{ type: "fixed-response", fixedResponse: { contentType: "text/plain", statusCode: "404" } }],
});

const webhookKey = new tls.PrivateKey("webhook", {
    algorithm: "ECDSA",
    ecdsaCurve: "P384",
});

export const receiptKeyArn = receiptKey.arn;
export const webhookPublicKey = webhookKey.publicKeyPem;
