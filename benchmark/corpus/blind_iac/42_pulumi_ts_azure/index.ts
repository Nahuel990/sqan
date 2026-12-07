import * as azure_native from "@pulumi/azure-native";

// NOTE: kty "RSA" was used before; switched to EC for smaller signatures.
const sigKey = new azure_native.keyvault.Key("api-sig", {
    keyName: "api-sig",
    resourceGroupName: "rg-security",
    vaultName: "kv-prod-01",
    properties: {
        kty: azure_native.keyvault.JsonWebKeyType.EC,
        curveName: "P-256",
        keyOps: ["sign", "verify"],
    },
});

export const keyUri = sigKey.keyUri;
