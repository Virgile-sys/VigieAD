using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Certificat utilise par la plateforme pour s'authentifier aupres d'Entra ID (private_key_jwt).
/// Plus sur qu'un secret client : rien de reutilisable ne transite, et la cle privee ne quitte pas le serveur
/// (stockee chiffree par Data Protection dans la base).
/// </summary>
public sealed class CertificatClient
{
    private readonly ProtecteurSecrets _secrets;
    public CertificatClient(ProtecteurSecrets secrets) => _secrets = secrets;

    public const int DureeMois = 24;

    /// <summary>Genere un certificat auto-signe RSA 3072. Renvoie le certificat (avec cle) et son PFX chiffre pour la base.</summary>
    public (X509Certificate2 Certificat, string PfxProtege) Generer(string nomOrganisation)
    {
        using var rsa = RSA.Create(3072);
        var nom = new string(nomOrganisation.Where(c => char.IsLetterOrDigit(c) || c is ' ' or '-').ToArray()).Trim();
        var req = new CertificateRequest($"CN=Plateforme d'audit{(nom.Length > 0 ? " - " + nom : "")}",
            rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var maintenant = DateTimeOffset.UtcNow;
        using var cert = req.CreateSelfSigned(maintenant.AddMinutes(-5), maintenant.AddMonths(DureeMois));
        var pfx = cert.Export(X509ContentType.Pkcs12);
        try
        {
            var protege = _secrets.Proteger(Convert.ToBase64String(pfx));
            return (Charger(pfx), protege);
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    public X509Certificate2? Lire(string? pfxProtege)
    {
        var b64 = _secrets.Lire(pfxProtege);
        if (b64 is null) return null;
        var pfx = Convert.FromBase64String(b64);
        try { return Charger(pfx); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    private static X509Certificate2 Charger(byte[] pfx)
        // EphemeralKeySet : la cle reste en memoire, rien n'est ecrit dans le magasin de certificats Windows.
        => X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.EphemeralKeySet);

    /// <summary>Assertion signee (RFC 7523) presentee a Entra ID a la place d'un secret client.</summary>
    public static string CreerAssertion(X509Certificate2 certificat, string tenantId, string clientId)
    {
        var maintenant = DateTime.UtcNow;
        var descripteur = new SecurityTokenDescriptor
        {
            Issuer = clientId,
            Audience = $"https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/token",
            Subject = new ClaimsIdentity(new[]
            {
                new Claim("sub", clientId),
                new Claim("jti", Guid.NewGuid().ToString()),
            }),
            IssuedAt = maintenant,
            NotBefore = maintenant,
            Expires = maintenant.AddMinutes(5),
            SigningCredentials = new X509SigningCredentials(certificat, SecurityAlgorithms.RsaSha256),
        };
        return new JsonWebTokenHandler().CreateToken(descripteur);
    }
}
