using System.Net;
using System.Text.RegularExpressions;
using AuditPlateforme.Web.Data;
using Microsoft.AspNetCore.DataProtection;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// ModeConfiguration : pas encore de mot de passe Admin de secours (ou fichier RECONFIGURER depose) ;
/// seule la page /Setup, depuis le serveur, est accessible. EntraActif : connexion Microsoft configuree.
/// </summary>
public sealed class EtatPlateforme(bool modeConfiguration, bool entraActif = false)
{
    private volatile bool _modeConfiguration = modeConfiguration;
    /// <summary>Repasse a false des que le mot de passe Admin est defini (sans redemarrage).</summary>
    public bool ModeConfiguration { get => _modeConfiguration; set => _modeConfiguration = value; }
    private volatile bool _entraActif = entraActif;
    /// <summary>Passe a true des que la connexion Microsoft est configuree (sans redemarrage, voir ActivationEntra).</summary>
    public bool EntraActif { get => _entraActif; set => _entraActif = value; }
}

/// <summary>
/// Chiffre les secrets (mots de passe, secret client) avant leur ecriture en base.
/// Cles gerees par ASP.NET Core Data Protection, stockees dans Donnees\Cles
/// et protegees par DPAPI (machine) sous Windows.
/// </summary>
public sealed class ProtecteurSecrets
{
    private readonly IDataProtector _protector;
    public ProtecteurSecrets(IDataProtectionProvider provider)
        => _protector = provider.CreateProtector("AuditPlateforme.Secrets.v1");

    public string Proteger(string valeur) => _protector.Protect(valeur);

    public string? Lire(string? valeurProtegee)
        => string.IsNullOrEmpty(valeurProtegee) ? null : _protector.Unprotect(valeurProtegee);
}

/// <summary>Tracabilite des actions (qui, quand, depuis ou, quoi). Ne jamais y ecrire de secret.</summary>
public sealed class Journal
{
    private readonly BaseDonnees _db;
    private readonly IHttpContextAccessor _http;
    private readonly ILogger<Journal> _log;

    public Journal(BaseDonnees db, IHttpContextAccessor http, ILogger<Journal> log)
    { _db = db; _http = http; _log = log; }

    public EvenementJournal Ecrire(string action, string detail = "", string? auteur = null)
    {
        var ctx = _http.HttpContext;
        var utilisateur = auteur ?? ctx?.User.FindFirst("preferred_username")?.Value
                          ?? ctx?.User.Identity?.Name
                          ?? "(assistant local)";
        var evt = new EvenementJournal
        {
            Utilisateur = utilisateur,
            AdresseIp = ctx?.Connection.RemoteIpAddress?.ToString() ?? "",
            Action = action,
            Detail = detail,
        };
        _db.AjouterEvenement(evt);
        _log.LogInformation(Traducteur.Log("Journal : {Utilisateur} {Action} {Detail}"), utilisateur, Traducteur.LibreServeur(action), Traducteur.LibreServeur(detail));
        return evt;
    }
}

/// <summary>Redemarre l'application (IIS la relance a la requete suivante).</summary>
public sealed class ActivationEntra
{
    private readonly BaseDonnees _db;
    private readonly EtatPlateforme _etat;
    private readonly Microsoft.AspNetCore.Authentication.IAuthenticationSchemeProvider _schemas;
    private readonly Microsoft.Extensions.Options.IOptionsMonitorCache<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions> _cache;
    private readonly object _verrou = new();

    public ActivationEntra(BaseDonnees db, EtatPlateforme etat,
        Microsoft.AspNetCore.Authentication.IAuthenticationSchemeProvider schemas,
        Microsoft.Extensions.Options.IOptionsMonitorCache<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions> cache)
    { _db = db; _etat = etat; _schemas = schemas; _cache = cache; }

    /// <summary>
    /// Applique la configuration Microsoft en base a la volee : active (ou desactive) le schema OIDC
    /// et vide ses options en cache pour relire locataire, application et certificat.
    /// Sous IIS (in-process), un redemarrage demande par l'application n'est pas fiable : on n'en depend plus.
    /// </summary>
    public void Appliquer()
    {
        const string nom = Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectDefaults.AuthenticationScheme;
        var p = _db.LireParametres();
        var actif = !_etat.ModeConfiguration && p.ConfigurationInitialeTerminee && !string.IsNullOrEmpty(p.EntraClientId);
        lock (_verrou)
        {
            _cache.TryRemove(nom);
            var present = _schemas.GetSchemeAsync(nom).GetAwaiter().GetResult() is not null;
            if (actif && !present)
                _schemas.AddScheme(new Microsoft.AspNetCore.Authentication.AuthenticationScheme(nom,
                    Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectDefaults.DisplayName,
                    typeof(Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectHandler)));
            else if (!actif && present)
                _schemas.RemoveScheme(nom);
            _etat.EntraActif = actif;
        }
    }
}

/// <summary>Regles de validation des saisies (liste blanche).</summary>
public static partial class Valider
{
    [GeneratedRegex(@"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")]
    private static partial Regex RegexFqdn();

    [GeneratedRegex(@"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")]
    private static partial Regex RegexHote();

    // DOMAINE\utilisateur (NetBIOS ou nom DNS complet) ou utilisateur@domaine. Aucun guillemet ni caractere de controle.
    [GeneratedRegex(@"^([A-Za-z0-9][A-Za-z0-9.-]{0,252}\\[A-Za-z0-9._$-][A-Za-z0-9._ $-]{0,63}|[A-Za-z0-9._%+$-]{1,64}@[A-Za-z0-9.-]{1,253})$")]
    private static partial Regex RegexCompte();

    // Chemin UNC (\\serveur\partage\...) ou local (D:\...). Interdit guillemets, accents graves et caracteres de controle.
    [GeneratedRegex(@"^(\\\\[A-Za-z0-9._-]{1,253}\\[^\\/:*?""<>|`\x00-\x1F]{1,80}(\\[^\\/:*?""<>|`\x00-\x1F]{1,255})*|[A-Za-z]:\\([^\\/:*?""<>|`\x00-\x1F]{1,255}\\?)*)\\?$")]
    private static partial Regex RegexChemin();

    [GeneratedRegex(@"^([01][0-9]|2[0-3]):[0-5][0-9]$")]
    private static partial Regex RegexHeure();

    [GeneratedRegex(@"^[\p{L}\p{N} ._'()\\@-]{1,64}$")]
    private static partial Regex RegexLibelle();

    public static bool Fqdn(string? v) => v is not null && RegexFqdn().IsMatch(v);
    public static bool Hote(string? v) => v is not null && RegexHote().IsMatch(v);
    public static bool Compte(string? v) => v is not null && RegexCompte().IsMatch(v);
    public static bool Chemin(string? v) => v is not null && RegexChemin().IsMatch(v);
    public static bool Heure(string? v) => v is not null && RegexHeure().IsMatch(v);
    public static bool Libelle(string? v) => v is not null && RegexLibelle().IsMatch(v);
    public static bool Guid(string? v) => System.Guid.TryParse(v, out var g) && g != System.Guid.Empty;

    public static bool Courriel(string? v)
    {
        if (string.IsNullOrWhiteSpace(v) || v.Length > 254) return false;
        try { return new System.Net.Mail.MailAddress(v).Address == v; }
        catch (FormatException) { return false; }
    }

    /// <summary>Decoupe une saisie multi-lignes (une valeur par ligne ou separee par ; ou ,).</summary>
    public static List<string> Liste(string? saisie)
        => (saisie ?? "")
            .Split(new[] { '\r', '\n', ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public static bool EstLocal(HttpContext ctx)
        => ctx.Connection.RemoteIpAddress is { } ip && IPAddress.IsLoopback(ip);
}

public static class Ids
{
    public static LiteDB.ObjectId? Lire(string? valeur)
    {
        if (string.IsNullOrEmpty(valeur) || valeur.Length != 24 || !valeur.All(Uri.IsHexDigit)) return null;
        return new LiteDB.ObjectId(valeur);
    }
}
