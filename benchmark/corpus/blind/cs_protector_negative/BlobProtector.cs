using System;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;

namespace Storage;

public sealed class BlobProtector
{
    private readonly byte[] _key;
    private readonly ILogger<BlobProtector> _log;

    public BlobProtector(byte[] key, ILogger<BlobProtector> log)
    {
        _key = key;
        _log = log;
    }

    public byte[] Seal(byte[] plaintext)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var ct = new byte[plaintext.Length];
        using var gcm = new AesGcm(_key, 16);
        gcm.Encrypt(nonce, plaintext, ct, tag);
        var output = new byte[12 + 16 + ct.Length];
        nonce.CopyTo(output, 0);
        tag.CopyTo(output, 12);
        ct.CopyTo(output, 28);
        return output;
    }

    public string Etag(byte[] data) => Convert.ToHexString(HMACSHA256.HashData(_key, data));

    public string Fingerprint(byte[] data) => Convert.ToHexString(SHA256.HashData(data));

    public void RejectLegacy(string format)
    {
        if (format == "rsa-oaep")
        {
            _log.LogWarning("RSA-OAEP wrapped blobs are no longer supported");
        }
    }
}
