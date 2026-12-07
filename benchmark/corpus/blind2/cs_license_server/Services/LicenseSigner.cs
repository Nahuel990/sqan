using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LicenseServer.Services;

public sealed class LicenseSigner : IDisposable
{
    private readonly ECDsa _key;

    public LicenseSigner(string? pkcs8Pem)
    {
        _key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        if (pkcs8Pem is not null)
            _key.ImportFromPem(pkcs8Pem);
    }

    public string SignLicense(object license)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(license);
        var sig = _key.SignData(payload, HashAlgorithmName.SHA384);
        return Convert.ToBase64String(payload) + "." + Convert.ToBase64String(sig);
    }

    public void Dispose() => _key.Dispose();
}
