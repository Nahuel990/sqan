using System;
using System.Security.Cryptography;

namespace SyncClient;

public static class KeyExchange
{
    public static (byte[] PublicKey, byte[] SessionKey) Derive(byte[] peerSpki)
    {
        using var local = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        using var peer = ECDiffieHellman.Create();
        peer.ImportSubjectPublicKeyInfo(peerSpki, out _);
        byte[] secret = local.DeriveKeyFromHash(peer.PublicKey, HashAlgorithmName.SHA384);
        return (local.ExportSubjectPublicKeyInfo(), secret);
    }

#if LEGACY_DSA
    public static byte[] LegacySign(byte[] data)
    {
        using var dsa = DSA.Create(2048);
        return dsa.SignData(data, HashAlgorithmName.SHA256);
    }
#endif
}
