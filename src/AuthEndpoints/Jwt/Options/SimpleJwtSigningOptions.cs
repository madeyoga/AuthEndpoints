using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace AuthEndpoints.Jwt;

/// <summary>
/// Selects the key and algorithm that sign access tokens.
/// The same key validates them unless <see cref="SimpleJwtOptions.TokenValidationParameters"/> is set.
/// </summary>
public class SimpleJwtSigningOptions
{
    /// <summary>
    /// Key types for signing. Each value reads one key property and has a default JWT algorithm.
    /// </summary>
    public enum SigningAlgorithm
    {
        /// <summary>
        /// Shared secret from <see cref="SymmetricKey"/>. Defaults to HS256.
        /// </summary>
        Symmetric,
        /// <summary>
        /// RSA key from <see cref="RsaKey"/>. Defaults to RS256.
        /// </summary>
        Rsa,
        /// <summary>
        /// ECDSA key from <see cref="EcdsaKey"/>. Defaults to ES256.
        /// </summary>
        Ecdsa,
        /// <summary>
        /// Certificate from <see cref="Certificate"/>. Defaults to RS256.
        /// </summary>
        X509
    }

    /// <summary>
    /// Selects which key property is used and the default JWT algorithm.
    /// Defaults to <see cref="SigningAlgorithm.Symmetric"/>.
    /// </summary>
    public SigningAlgorithm Algorithm { get; set; } = SigningAlgorithm.Symmetric;

    /// <summary>
    /// JWT algorithm name to use instead of the default for <see cref="Algorithm"/>, such as RS512.
    /// Does not change which key is used, so it must be compatible with that key.
    /// </summary>
    public string? AlgorithmOverride { get; set; }

    /// <summary>
    /// Symmetric signing key (required when <see cref="Algorithm"/> is <see cref="SigningAlgorithm.Symmetric"/>).
    /// Must be set explicitly; a random per-process default is not used.
    /// </summary>
    public string? SymmetricKey { get; set; }

    /// <summary>
    /// RSA private key (required when <see cref="Algorithm"/> is <see cref="SigningAlgorithm.Rsa"/>).
    /// </summary>
    public RSA? RsaKey { get; set; }
    /// <summary>
    /// ECDSA private key (required when <see cref="Algorithm"/> is <see cref="SigningAlgorithm.Ecdsa"/>).
    /// </summary>
    public ECDsa? EcdsaKey { get; set; }
    /// <summary>
    /// Signing certificate (required when <see cref="Algorithm"/> is <see cref="SigningAlgorithm.X509"/>).
    /// Must include its private key.
    /// </summary>
    public X509Certificate2? Certificate { get; set; }

    /// <summary>
    /// Creates the security key for <see cref="Algorithm"/>.
    /// Throws <see cref="InvalidOperationException"/> when the matching key property is null.
    /// </summary>
    public SecurityKey ToSecurityKey()
    {
        return Algorithm switch
        {
            SigningAlgorithm.Symmetric =>
                new SymmetricSecurityKey(Encoding.UTF8.GetBytes(
                    SymmetricKey ?? throw new InvalidOperationException(
                        "SymmetricKey is required. Set SimpleJwtOptions.SigningOptions.SymmetricKey to a stable secret."))),

            SigningAlgorithm.Rsa =>
                new RsaSecurityKey(RsaKey ?? throw new InvalidOperationException(
                    "RsaKey is required when Algorithm is Rsa. Set SimpleJwtOptions.SigningOptions.RsaKey.")),

            SigningAlgorithm.Ecdsa =>
                new ECDsaSecurityKey(EcdsaKey ?? throw new InvalidOperationException(
                    "EcdsaKey is required when Algorithm is Ecdsa. Set SimpleJwtOptions.SigningOptions.EcdsaKey.")),

            SigningAlgorithm.X509 =>
                new X509SecurityKey(Certificate ?? throw new InvalidOperationException(
                    "Certificate is required when Algorithm is X509. Set SimpleJwtOptions.SigningOptions.Certificate.")),

            _ => throw new NotSupportedException()
        };
    }

    /// <summary>
    /// Returns <see cref="AlgorithmOverride"/> if it is not null, otherwise the default for <see cref="Algorithm"/>:
    /// HS256, RS256 (RSA and X509), or ES256.
    /// </summary>
    public string GetAlgorithm()
    {
        return AlgorithmOverride ?? Algorithm switch
        {
            SigningAlgorithm.Symmetric => SecurityAlgorithms.HmacSha256,
            SigningAlgorithm.Rsa => SecurityAlgorithms.RsaSha256,
            SigningAlgorithm.Ecdsa => SecurityAlgorithms.EcdsaSha256,
            SigningAlgorithm.X509 => SecurityAlgorithms.RsaSha256,
            _ => throw new NotSupportedException()
        };
    }

    /// <summary>
    /// Combines <see cref="ToSecurityKey"/> and <see cref="GetAlgorithm"/> into the credentials that sign access tokens.
    /// </summary>
    public SigningCredentials ToSigningCredentials() => new (ToSecurityKey(), GetAlgorithm());
}
