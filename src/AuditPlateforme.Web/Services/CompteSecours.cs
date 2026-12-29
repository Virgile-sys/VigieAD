using System.Security.Claims;
using System.Security.Cryptography;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Compte « Admin » de secours (break glass). Utilisable uniquement depuis le serveur lui-meme (localhost),
/// mot de passe long stocke sous forme d'empreinte PBKDF2-SHA512, verrouillage apres echecs repetes.
/// </summary>
public sealed class CompteSecours
{
    public const string Identifiant = "Admin";
    public const string IdInterne = "admin-secours";
    public const string ClaimMode = "ap_auth";
    public const string ModeSecours = "secours";
    public const int LongueurMin = 14;
    public static readonly TimeSpan DureeSession = TimeSpan.FromHours(1);

    private const int Iterations = 210_000;
    private const int EchecsMax = 5;
    private static readonly TimeSpan DureeVerrou = TimeSpan.FromMinutes(15);

    private readonly BaseDonnees _db;
    private readonly object _verrou = new();
    private int _echecs;
    private DateTime _verrouJusqua = DateTime.MinValue;

    public CompteSecours(BaseDonnees db) => _db = db;

    /// <summary>Message d'erreur si le mot de passe ne convient pas, sinon null.</summary>
    public static string? Controler(string? mdp, string? confirmation)
    {
        if (string.IsNullOrEmpty(mdp) || mdp.Length < LongueurMin) return $"Au moins {LongueurMin} caractères.";
        if (mdp.Length > 256) return "256 caractères au plus.";
        if (mdp != confirmation) return "Les deux saisies sont différentes.";
        if (mdp.Contains("admin", StringComparison.OrdinalIgnoreCase)) return "Le mot de passe ne doit pas contenir « admin ».";
        if (mdp.Distinct().Count() < 6) return "Mot de passe trop répétitif.";
        return null;
    }

    public static string Empreinte(string mdp)
    {
        var sel = RandomNumberGenerator.GetBytes(16);
        var h = Rfc2898DeriveBytes.Pbkdf2(mdp, sel, Iterations, HashAlgorithmName.SHA512, 32);
        return $"pbkdf2-sha512${Iterations}${Convert.ToBase64String(sel)}${Convert.ToBase64String(h)}";
    }

    private static bool Correspond(string mdp, string empreinte)
    {
        var p = empreinte.Split('$');
        if (p.Length != 4 || p[0] != "pbkdf2-sha512" || !int.TryParse(p[1], out var it) || it < 100_000) return false;
        var sel = Convert.FromBase64String(p[2]);
        var attendu = Convert.FromBase64String(p[3]);
        var h = Rfc2898DeriveBytes.Pbkdf2(mdp, sel, it, HashAlgorithmName.SHA512, attendu.Length);
        return CryptographicOperations.FixedTimeEquals(h, attendu);
    }

    public void Definir(string mdp)
    {
        var p = _db.LireParametres();
        p.AdminSecoursEmpreinte = Empreinte(mdp);
        p.AdminSecoursModifie = DateTime.UtcNow;
        _db.EnregistrerParametres(p);
    }

    public enum Resultat { Ok, Refuse, Verrouille }

    public Resultat Verifier(string? identifiant, string? mdp, out TimeSpan attente)
    {
        attente = TimeSpan.Zero;
        lock (_verrou)
        {
            if (_verrouJusqua > DateTime.UtcNow) { attente = _verrouJusqua - DateTime.UtcNow; return Resultat.Verrouille; }
        }
        var empreinte = _db.LireParametres().AdminSecoursEmpreinte;
        // Le calcul est fait meme si l'identifiant est faux : meme temps de reponse.
        var ok = empreinte is not null && Correspond(mdp ?? "", empreinte)
                 & string.Equals(identifiant?.Trim(), Identifiant, StringComparison.OrdinalIgnoreCase);
        lock (_verrou)
        {
            if (ok) { _echecs = 0; return Resultat.Ok; }
            if (++_echecs >= EchecsMax) { _echecs = 0; _verrouJusqua = DateTime.UtcNow + DureeVerrou; }
            return Resultat.Refuse;
        }
    }

    public bool VerifierActuel(string? mdp)
    {
        var e = _db.LireParametres().AdminSecoursEmpreinte;
        return e is not null && Correspond(mdp ?? "", e);
    }

    public static ClaimsPrincipal Principal()
    {
        var id = new ClaimsIdentity(new[]
        {
            new Claim("name", "Admin (compte de secours)"),
            new Claim("oid", IdInterne),
            new Claim(ClaimMode, ModeSecours),
            new Claim(RolesPlateforme.Claim, RolesPlateforme.Administrateur),
        }, "Secours", "name", RolesPlateforme.Claim);
        return new ClaimsPrincipal(id);
    }
}
