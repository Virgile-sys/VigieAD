using System.Text;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Exports des comptes utilisateurs : CSV (Excel) et page HTML autonome et interactive (meme squelette securise que le parc).
/// Contenu sensible (comptes a privileges, mots de passe sans expiration) : a reserver aux equipes autorisees.
/// </summary>
public static class ExportUtilisateurs
{
    /// <summary>Comptes actives des domaines actifs (contenu joint au rapport par mail).</summary>
    public static List<CompteUtilisateur> PourRapport(BaseDonnees db)
    {
        var domaines = db.Domaines.Find(d => d.Actif).Select(d => d.Nom).ToList();
        return new ClassementComptes(db.LireParametres()).Appliquer(db.Utilisateurs.Find(x => domaines.Contains(x.Cible)).Where(x => x.Actif)
            .OrderBy(x => x.Cible).ThenBy(x => x.Identifiant, StringComparer.OrdinalIgnoreCase).ToList());
    }

    public static string NomFichier(string extension, IReadOnlyCollection<string> domaines)
        => "utilisateurs-" + new string((domaines.Count == 1 ? domaines.First() : "domaines").Where(c => char.IsLetterOrDigit(c) || c is '.' or '-').ToArray())
           + "-" + DateTime.Now.ToString("yyyyMMdd") + "." + extension;

    public static string Usage(string u) => u switch { "Desactive" => "Désactivé", "Obsolete" => "Obsolète", "Jamais utilise" => "Jamais utilisé", "Secours" => "Compte de secours", _ => u };

    private static readonly string[] Entetes = { "Domaine", "Identifiant", "Nom affiché", "UPN", "Activé", "Usage", "Dernière connexion", "Mot de passe changé le",
        "Mot de passe sans expiration", "Privilégié", "SPN", "Créé le", "Criticité", "Score", "Raisons", "Emplacement", "Description" };

    private static IEnumerable<string> EntetesCsv(bool avecType) => avecType ? Entetes.Append("Type de compte") : Entetes;

    /// <summary>CSV UTF-8 avec BOM (Excel), separateur « ; », protege contre l'injection de formules.</summary>
    /// <param name="avecType">Ajoute la colonne « Type de compte » (OU renseignees dans Comptes utilisateurs).</param>
    public static byte[] Csv(IEnumerable<CompteUtilisateur> comptes, Traducteur t, bool avecType)
    {
        static string Champ(string? v)
        {
            v ??= "";
            if (v.Length > 0 && "=+-@\t\r".Contains(v[0])) v = "'" + v;
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }
        string B(bool b) => t[b ? "Oui" : "Non"];
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(';', EntetesCsv(avecType).Select(x => Champ(t[x]))));
        foreach (var x in comptes)
            sb.AppendLine(string.Join(';', new[] { x.Cible, x.Identifiant, x.NomAffiche, x.Upn, B(x.Actif), t[Usage(x.Usage)],
                x.DerniereConnexion?.ToLocalTime().ToString("yyyy-MM-dd HH:mm"), x.MdpChange?.ToLocalTime().ToString("yyyy-MM-dd"), B(x.MdpNExpireJamais),
                B(x.Privilegie), B(x.Spn), x.Cree?.ToLocalTime().ToString("yyyy-MM-dd"), t[x.Criticite], x.Score.ToString(), t.Libre(x.Raisons),
                x.Emplacement, x.Description }.Concat(avecType ? new[] { t[ClassementComptes.Libelle(x.Type)] } : Array.Empty<string>()).Select(Champ)));
        return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
    }

    /// <summary>Page HTML autonome et interactive : pastilles, recherche, compteurs cliquables, courbes, camemberts, tri, CSV de la selection.</summary>
    public static string Html(IReadOnlyList<CompteUtilisateur> comptes, Traducteur t, bool avecType, string organisation, string filtres, IReadOnlyCollection<string> domaines, IEnumerable<Mesure> mesures)
    {
        var titre = t["Utilisateurs"] + (string.IsNullOrEmpty(organisation) ? "" : " · " + organisation);
        var collecte = comptes.Count > 0 ? comptes.Max(x => x.CollecteLe) : (DateTime?)null;
        var libelles = ExportParc.LibellesCommuns(t);
        libelles["comptes"] = t["comptes"];
        libelles["privilegies"] = t["comptes actifs à privilèges"];
        libelles["dormants"] = t["comptes actifs dormants (inactifs, obsolètes, jamais utilisés)"];
        libelles["sansExpiration"] = t["mots de passe sans expiration"];
        libelles["repartition"] = t["usage des comptes activés"];
        libelles["activesCourt"] = t["activés"];
        libelles["nExpireJamais"] = t["n'expire jamais"];
        libelles["resultats"] = t["{0} compte(s) affiché(s)"];
        libelles["secCourbes"] = t["Évolution des anomalies"];
        libelles["secUsage"] = t["Utilisation des comptes"];
        libelles["types"] = ClassementComptes.Types.Append("").ToDictionary(x => x == "" ? "aucun" : x, x => t[ClassementComptes.Libelle(x)]);
        libelles["col"] = new Dictionary<string, string>
        {
            ["domaine"] = t["Domaine"], ["identifiant"] = t["Identifiant"], ["nomAffiche"] = t["Nom affiché"], ["etat"] = t["État"], ["type"] = t["Type de compte"],
            ["connexion"] = t["Dernière connexion"], ["mdp"] = t["Mot de passe changé le"], ["privilegie"] = t["Privilégié"],
            ["criticite"] = t["Criticité"], ["score"] = t["Score"], ["emplacement"] = t["Emplacement"], ["raisons"] = t["Raisons"],
        };
        var donnees = new
        {
            mode = "utilisateurs",
            avecType,
            domaines = domaines.OrderBy(d => d).ToList(),
            postes = comptes.Select(x => new
            {
                d = x.Cible, n = x.Identifiant, nom = x.NomAffiche, upn = x.Upn, a = x.Actif, u = x.Usage, p = x.Privilegie, nx = x.MdpNExpireJamais,
                spn = x.Spn, c = x.DerniereConnexion?.ToLocalTime().ToString("yyyy-MM-dd"), cx = x.DerniereConnexion?.ToLocalTime().ToString("yyyy-MM-dd HH:mm"),
                mdp = x.MdpChange?.ToLocalTime().ToString("yyyy-MM-dd"), cree = x.Cree?.ToLocalTime().ToString("yyyy-MM-dd"),
                cr = x.Criticite, sc = x.Score, r = t.Libre(x.Raisons), e = x.Emplacement, desc = x.Description, ty = x.Type,
            }),
            mesures = ExportParc.Mesures(mesures, domaines, Categories.Utilisateurs),
            libelles,
            csvEntetes = EntetesCsv(avecType).Select(x => t[x]),
        };
        return ExportParc.Page(titre, t, domaines, filtres, collecte, NomFichier("csv", domaines), Convert.ToBase64String(Csv(comptes, t, avecType)), donnees,
            t["Rechercher (identifiant, nom, UPN, emplacement, description)"], t["Liste des comptes"]);
    }
}
