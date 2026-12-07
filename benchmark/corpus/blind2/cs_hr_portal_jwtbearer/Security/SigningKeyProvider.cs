using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace HrPortal.Api.Security;

public static class SigningKeyProvider
{
    public static SecurityKey FromPemFile(string path)
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(path));
        return new RsaSecurityKey(rsa) { KeyId = Path.GetFileNameWithoutExtension(path) };
    }
}
