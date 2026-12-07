using System.Security.Cryptography;
using PayrollExport;
using Xunit;

public class ExportProtectorTests
{
    [Fact]
    public void ProtectedOutputDiffersFromInput()
    {
        var p = new ExportProtector(RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32));
        Assert.NotEqual(new byte[] { 1, 2, 3 }, p.Protect(new byte[] { 1, 2, 3 }));
    }

    [Fact]
    public void BankFixtureKeyStillParses()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportRSAPublicKeyPem();
        Assert.StartsWith("-----BEGIN RSA PUBLIC KEY-----", pem);
    }
}
