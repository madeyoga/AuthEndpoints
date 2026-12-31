using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AuthEndpoints.Jwt;
using Microsoft.IdentityModel.Tokens;

namespace AuthEndpoints.Tests;

public class SimpleJwtSigningOptionsTests
{
    private const string TestSecret = "TestOnly_AuthEndpoints_Jwt_SigningKey_32chars!";

    [Fact]
    public void ToSecurityKey_WhenSymmetricKeyIsMissing_ThrowsInvalidOperationException()
    {
        var options = new SimpleJwtSigningOptions
        {
            Algorithm = SimpleJwtSigningOptions.SigningAlgorithm.Symmetric,
        };

        var exception = Assert.Throws<InvalidOperationException>(options.ToSecurityKey);

        Assert.Equal(
            "SymmetricKey is required. Set SimpleJwtOptions.SigningOptions.SymmetricKey to a stable secret.",
            exception.Message);
    }

    [Theory]
    [InlineData(SimpleJwtSigningOptions.SigningAlgorithm.Rsa, "RsaKey")]
    [InlineData(SimpleJwtSigningOptions.SigningAlgorithm.Ecdsa, "EcdsaKey")]
    [InlineData(SimpleJwtSigningOptions.SigningAlgorithm.X509, "Certificate")]
    public void ToSecurityKey_WhenKeyIsMissing_NamesThePropertyAndTheAlgorithm(
        SimpleJwtSigningOptions.SigningAlgorithm algorithm,
        string property)
    {
        var options = new SimpleJwtSigningOptions { Algorithm = algorithm };

        var exception = Assert.Throws<InvalidOperationException>(options.ToSecurityKey);

        Assert.Equal(
            $"{property} is required when Algorithm is {algorithm}. " +
            $"Set SimpleJwtOptions.SigningOptions.{property}.",
            exception.Message);
    }

    [Fact]
    public void ToSecurityKey_Symmetric_ReturnsSymmetricSecurityKeyAndDefaultAlgorithm()
    {
        var options = new SimpleJwtSigningOptions
        {
            Algorithm = SimpleJwtSigningOptions.SigningAlgorithm.Symmetric,
            SymmetricKey = TestSecret,
        };

        var key = Assert.IsType<SymmetricSecurityKey>(options.ToSecurityKey());

        Assert.Equal(Encoding.UTF8.GetBytes(TestSecret), key.Key);
        Assert.Equal(SecurityAlgorithms.HmacSha256, options.GetAlgorithm());
    }

    [Fact]
    public void ToSecurityKey_Rsa_ReturnsRsaSecurityKeyAndDefaultAlgorithm()
    {
        using var rsa = RSA.Create(2048);
        var options = new SimpleJwtSigningOptions
        {
            Algorithm = SimpleJwtSigningOptions.SigningAlgorithm.Rsa,
            RsaKey = rsa,
        };

        var key = Assert.IsType<RsaSecurityKey>(options.ToSecurityKey());

        Assert.Same(rsa, key.Rsa);
        Assert.Equal(SecurityAlgorithms.RsaSha256, options.GetAlgorithm());
    }

    [Fact]
    public void ToSecurityKey_Ecdsa_ReturnsEcdsaSecurityKeyAndDefaultAlgorithm()
    {
        using var ecdsa = ECDsa.Create();
        var options = new SimpleJwtSigningOptions
        {
            Algorithm = SimpleJwtSigningOptions.SigningAlgorithm.Ecdsa,
            EcdsaKey = ecdsa,
        };

        var key = Assert.IsType<ECDsaSecurityKey>(options.ToSecurityKey());

        Assert.Same(ecdsa, key.ECDsa);
        Assert.Equal(SecurityAlgorithms.EcdsaSha256, options.GetAlgorithm());
    }

    [Fact]
    public void ToSecurityKey_X509_ReturnsX509SecurityKeyAndDefaultAlgorithm()
    {
        using var certificate = CreateCertificate();
        var options = new SimpleJwtSigningOptions
        {
            Algorithm = SimpleJwtSigningOptions.SigningAlgorithm.X509,
            Certificate = certificate,
        };

        var key = Assert.IsType<X509SecurityKey>(options.ToSecurityKey());

        Assert.Same(certificate, key.Certificate);
        Assert.Equal(SecurityAlgorithms.RsaSha256, options.GetAlgorithm());
    }

    [Fact]
    public void GetAlgorithm_WhenAlgorithmOverrideIsSet_ReturnsOverride()
    {
        var options = new SimpleJwtSigningOptions
        {
            Algorithm = SimpleJwtSigningOptions.SigningAlgorithm.Symmetric,
            AlgorithmOverride = SecurityAlgorithms.HmacSha512,
        };

        Assert.Equal(SecurityAlgorithms.HmacSha512, options.GetAlgorithm());
    }

    [Fact]
    public void ToSigningCredentials_UsesSecurityKeyAndAlgorithm()
    {
        var options = new SimpleJwtSigningOptions
        {
            Algorithm = SimpleJwtSigningOptions.SigningAlgorithm.Symmetric,
            SymmetricKey = TestSecret,
            AlgorithmOverride = SecurityAlgorithms.HmacSha384,
        };

        var credentials = options.ToSigningCredentials();

        Assert.IsType<SymmetricSecurityKey>(credentials.Key);
        Assert.Equal(SecurityAlgorithms.HmacSha384, credentials.Algorithm);
    }

    [Fact]
    public void UnsupportedAlgorithm_ThrowsNotSupportedException()
    {
        var options = new SimpleJwtSigningOptions
        {
            Algorithm = (SimpleJwtSigningOptions.SigningAlgorithm)999,
        };

        Assert.Throws<NotSupportedException>(options.ToSecurityKey);
        Assert.Throws<NotSupportedException>(options.GetAlgorithm);
    }

    private static X509Certificate2 CreateCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=authendpoints-jwt-test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        using var generated = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pfx), password: null);
    }
}
