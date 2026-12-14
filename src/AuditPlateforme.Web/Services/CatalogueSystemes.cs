using System.Text.RegularExpressions;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Criticite des ordinateurs parametrable par famille de systeme (page Criticites > Criticite ordinateurs).
/// Valeurs par defaut = comportement historique : Windows 10 et anterieurs, Server 2012 R2 et anterieurs obsoletes (+30, ELEVE minimum),
/// poste sans cle BitLocker +70.
/// </summary>
public static partial class CatalogueSystemes
{
    public sealed record Definition(string Cle, string Libelle, bool Serveur, int Points, string CriticiteMin, bool Obsolete, bool BitLocker = false);

    public const string PosteSansBitlocker = "PBL", ServeurSansBitlocker = "SBL";

    public static readonly Definition[] Tous =
    {
        new("W11", "Windows 11", false, 0, "", false),
        new("W10", "Windows 10", false, 30, Criticites.Eleve, true),
        new("W8", "Windows 8 et 8.1", false, 30, Criticites.Eleve, true),
        new("W7", "Windows 7 et inférieur (Vista, XP)", false, 30, Criticites.Eleve, true),
        new("PAUTRE", "Autre système ou système inconnu", false, 0, "", false),
        new(PosteSansBitlocker, "Poste sans clé de récupération BitLocker", false, 70, "", false, true),
        new("S2025", "Windows Server 2025", true, 0, "", false),
        new("S2022", "Windows Server 2022", true, 0, "", false),
        new("S2019", "Windows Server 2019", true, 0, "", false),
        new("S2016", "Windows Server 2016", true, 0, "", false),
        new("S2012", "Windows Server 2012 R2 et inférieur", true, 30, Criticites.Eleve, true),
        new("SAUTRE", "Autre version de Windows Server", true, 0, "", false),
        new(ServeurSansBitlocker, "Serveur sans clé de récupération BitLocker", true, 0, "", false, true),
    };

    public static readonly string[] CriticitesMin = { "", Criticites.Faible, Criticites.Moyen, Criticites.Eleve, Criticites.Critique };

    /// <summary>Regles en vigueur : celles enregistrees, completees par les valeurs par defaut (nouvelles familles comprises).</summary>
    public static Dictionary<string, RegleSysteme> Effectives(Parametres p)
    {
        var enregistrees = (p.ReglesOrdinateurs ?? new()).Where(r => r.Cle is not null).GroupBy(r => r.Cle).ToDictionary(g => g.Key, g => g.First());
        return Tous.ToDictionary(d => d.Cle, d => enregistrees.TryGetValue(d.Cle, out var r)
            ? new RegleSysteme { Cle = d.Cle, Points = Math.Clamp(r.Points, 0, 100), CriticiteMin = CriticitesMin.Contains(r.CriticiteMin) ? r.CriticiteMin : "", Obsolete = !d.BitLocker && r.Obsolete }
            : new RegleSysteme { Cle = d.Cle, Points = d.Points, CriticiteMin = d.CriticiteMin, Obsolete = d.Obsolete });
    }

    [GeneratedRegex(@"\b(2025|2022|2019|2016|2012|2008|2003|2000)\b")]
    private static partial Regex AnneeServeur();
    [GeneratedRegex(@"Windows 7|Vista|Windows XP|Windows 2000", RegexOptions.IgnoreCase)]
    private static partial Regex Ancien();

    public static bool EstServeur(string? os) => os?.Contains("Server", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Famille du systeme d'apres l'attribut operatingSystem de l'AD.</summary>
    public static string Famille(string? os)
    {
        if (string.IsNullOrWhiteSpace(os)) return "PAUTRE";
        if (EstServeur(os))
        {
            var m = AnneeServeur().Match(os);
            return !m.Success ? "SAUTRE" : m.Value switch { "2025" => "S2025", "2022" => "S2022", "2019" => "S2019", "2016" => "S2016", _ => "S2012" };
        }
        if (os.Contains("Windows 11", StringComparison.OrdinalIgnoreCase)) return "W11";
        if (os.Contains("Windows 10", StringComparison.OrdinalIgnoreCase)) return "W10";
        if (os.Contains("Windows 8", StringComparison.OrdinalIgnoreCase)) return "W8";
        if (Ancien().IsMatch(os)) return "W7";
        return "PAUTRE";
    }

    public static int Rang(string c) => c switch { Criticites.Critique => 4, Criticites.Eleve => 3, Criticites.Moyen => 2, Criticites.Faible => 1, _ => 0 };
}

/// <summary>Type d'ordinateur d'apres l'OU (postes / serveurs) ; hors de ces OU, d'apres le systeme.</summary>
public sealed class ClassementOrdinateurs
{
    private readonly List<(string Ou, bool Serveur)> _ous;
    public bool Configure => _ous.Count > 0;
    public ClassementOrdinateurs(Parametres p)
    {
        _ous = (p.OusPostes ?? new()).Select(o => (o, false)).Concat((p.OusServeurs ?? new()).Select(o => (o, true)))
            .OrderByDescending(x => x.o.Length).ToList();
    }
    /// <summary>Vrai = serveur, faux = poste, null = hors des OU renseignees.</summary>
    public bool? ParOu(string? emplacement)
    {
        if (string.IsNullOrEmpty(emplacement)) return null;
        foreach (var (ou, serveur) in _ous)
            if (emplacement.Equals(ou, StringComparison.OrdinalIgnoreCase) || emplacement.EndsWith("," + ou, StringComparison.OrdinalIgnoreCase))
                return serveur;
        return null;
    }
    public bool EstServeur(string? emplacement, string? os) => ParOu(emplacement) ?? CatalogueSystemes.EstServeur(os);
}
