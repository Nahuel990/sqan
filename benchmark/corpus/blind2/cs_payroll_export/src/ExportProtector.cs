using System.Security.Cryptography;

namespace PayrollExport;

/// <summary>Encrypts payroll export files before upload to the bank SFTP drop.</summary>
public sealed class ExportProtector
{
    private readonly byte[] _key;
    private readonly byte[] _macKey;

    public ExportProtector(byte[] key, byte[] macKey) { _key = key; _macKey = macKey; }

    public byte[] Protect(byte[] plain)
    {
        var nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        using (var aes = new AesGcm(_key, 16))
            aes.Encrypt(nonce, plain, cipher, tag);
        var body = nonce.Concat(tag).Concat(cipher).ToArray();
        var mac = HMACSHA256.HashData(_macKey, body);
        return body.Concat(mac).ToArray();
    }
}
