using System.Text.RegularExpressions;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Type de compte d'apres l'unite d'organisation : Administrateur, Service ou Utilisateur (vide = non classe).
/// Une OU couvre ses sous-OU ; si plusieurs OU correspondent, la plus precise (la plus longue) l'emporte.
/// </summary>
public sealed partial class ClassementComptes
{
    public const string Administrateur = "Administrateur", Service = "Service", Utilisateur = "Utilisateur";
    public static readonly string[] Types = { Administrateur, Service, Utilisateur };

    private readonly List<(string Ou, string Type)> _ous;
    public bool Configure => _ous.Count > 0;
    public bool OuAdministrateursConfigurees { get; }

    public ClassementComptes(Parametres p)
    {
        _ous = p.OusAdministrateurs.Select(o => (o, Administrateur))
            .Concat(p.OusServices.Select(o => (o, Service)))
            .Concat(p.OusUtilisateurs.Select(o => (o, Utilisateur)))
            .OrderByDescending(x => x.o.Length).ToList();
        OuAdministrateursConfigurees = p.OusAdministrateurs.Count > 0;
    }

    /// <summary>Type d'un compte d'apres son emplacement (nom distinctif du conteneur parent).</summary>
    public string Type(string? emplacement)
    {
        if (string.IsNullOrEmpty(emplacement)) return "";
        foreach (var (ou, type) in _ous)
            if (emplacement.Equals(ou, StringComparison.OrdinalIgnoreCase) || emplacement.EndsWith("," + ou, StringComparison.OrdinalIgnoreCase))
                return type;
        return "";
    }

    public List<CompteUtilisateur> Appliquer(List<CompteUtilisateur> comptes)
    {
        foreach (var c in comptes) c.Type = Type(c.Emplacement);
        return comptes;
    }

    public static string Libelle(string type) => type switch
    {
        Administrateur => "Administrateur", Service => "Service", Utilisateur => "Utilisateur", _ => "Non classé",
    };

    [GeneratedRegex(@"(?<!\\),")]
    private static partial Regex Virgule();
    [GeneratedRegex(@"^(OU|CN|DC)\s*=\s*(.+)$", RegexOptions.IgnoreCase)]
    private static partial Regex Composant();

    /// <summary>
    /// Nom distinctif d'OU ou de conteneur normalise (« OU=Admins,DC=contoso,DC=local »), ou null s'il est invalide :
    /// composants OU=, CN= ou DC= uniquement, se terminant par le domaine (DC=), 512 caracteres au plus, sans caractere de controle.
    /// </summary>
    public static string? Normaliser(string? ligne)
    {
        ligne = ligne?.Trim();
        if (string.IsNullOrEmpty(ligne) || ligne.Length > 512 || ligne.Any(char.IsControl)) return null;
        var parties = new List<string>();
        foreach (var brut in Virgule().Split(ligne))
        {
            var m = Composant().Match(brut.Trim());
            if (!m.Success || m.Groups[2].Value.Trim().Length == 0) return null;
            parties.Add(m.Groups[1].Value.ToUpperInvariant() + "=" + m.Groups[2].Value.Trim());
        }
        if (!parties[^1].StartsWith("DC=") || parties.All(x => x.StartsWith("DC="))) return null;
        // Les DC= doivent former la fin du nom (domaine), sans OU ni CN apres.
        var premierDc = parties.FindIndex(x => x.StartsWith("DC="));
        if (parties.Skip(premierDc).Any(x => !x.StartsWith("DC="))) return null;
        return string.Join(",", parties);
    }
}
