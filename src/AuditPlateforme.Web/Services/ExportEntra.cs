using System.Security.Cryptography;
using System.Text;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Pages;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Rapport HTML autonome et interactif Microsoft Entra ID (meme squelette securise que les autres exports : CSP par empreinte,
/// donnees JSON, script unique qui n'ecrit que via textContent). Liste des comptes faibles : contenu sensible.
/// </summary>
public static class ExportEntra
{
    private static readonly Lazy<string> Script = new(() =>
    {
        using var flux = typeof(ExportEntra).Assembly.GetManifestResourceStream("Export.entra.js") ?? throw new InvalidOperationException("Ressource absente : entra.js");
        using var lecteur = new StreamReader(flux, Encoding.UTF8);
        var js = lecteur.ReadToEnd().Replace("\r\n", "\n");
        if (js.Contains("</", StringComparison.Ordinal)) throw new InvalidOperationException("entra.js ne doit pas contenir « </ ».");
        return js;
    });
    private static readonly Lazy<string> Empreinte = new(() => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Script.Value))));

    public static string NomFichier(string extension) => "entra-id-" + DateTime.Now.ToString("yyyyMMdd") + "." + extension;

    private static readonly string[] Entetes = { "UPN", "Nom affiché", "Type", "État", "Dernière connexion", "MFA", "Méthodes MFA", "Rôles", "Compte AD", "Licences", "Criticité", "Score", "Raisons" };

    /// <summary>Comptes du rapport envoye par mail : anomalies seulement (le detail complet reste sur la plateforme).</summary>
    public static List<CompteEntra> PourRapport(BaseDonnees db)
        => db.ComptesEntra.Find(x => x.Criticite == Criticites.Critique || x.Criticite == Criticites.Eleve || x.Criticite == Criticites.Moyen || x.Criticite == Criticites.ANettoyer)
            .OrderByDescending(x => EntraIDModel.Rang(x.Criticite)).ThenByDescending(x => x.Score).ToList();

    private static string CompteAD(CompteEntra c) => c.Synchronise && c.IdentifiantAD is { } s ? (c.DomaineAD is { } d ? d + "\\" + s : s) : "";
    private static string Connexion(CompteEntra c, Traducteur t, bool disponible)
        => !disponible ? t["indisponible (licence)"] : c.DerniereConnexion?.ToLocalTime().ToString("d") ?? t["Jamais"];

    public static byte[] Csv(IEnumerable<CompteEntra> comptes, Traducteur t)
    {
        static string Champ(string? v)
        {
            v ??= "";
            if (v.Length > 0 && "=+-@\t\r".Contains(v[0])) v = "'" + v;
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(';', Entetes.Select(x => Champ(t[x]))));
        foreach (var c in comptes)
        {
            var dispo = c.Usage != "Inconnu";
            sb.AppendLine(string.Join(';', new[]
            {
                c.Upn, c.NomAffiche, t[EntraIDModel.TypeCompte(c)], t[EntraIDModel.LibelleEtat(c)], Connexion(c, t, dispo), t[EntraIDModel.LibelleMfa(c)],
                string.Join(", ", c.MethodesMfa), string.Join(", ", c.Roles.Select(r => t[r])), CompteAD(c), c.Licences.Count > 0 ? string.Join(", ", c.Licences) : c.Licencie ? t["Oui"] : "", t[c.Criticite], c.Score.ToString(),
                string.Join(" ; ", (c.Raisons ?? "").Split(" ; ", StringSplitOptions.RemoveEmptyEntries).Select(t.Libre)),
            }.Select(Champ)));
        }
        return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
    }

    public static string Html(IReadOnlyList<CompteEntra> comptes, IReadOnlyList<Anomalie> locataire, Traducteur t, Parametres p, string nomLocataire, IEnumerable<Mesure> mesures)
    {
        var titre = t["Microsoft Entra ID"] + (string.IsNullOrEmpty(p.NomOrganisation) ? "" : " · " + p.NomOrganisation);
        var collecte = comptes.Count > 0 ? comptes.Max(c => c.CollecteLe) : (DateTime?)null;
        var connexions = p.AuditEntraConnexionsDisponibles != false;
        var mfa = p.AuditEntraMfaDisponible != false;
        var manques = new List<string>();
        if (!connexions) manques.Add(t["Dates de dernière connexion indisponibles (licence Entra ID P1 ou P2 requise) : les comptes dormants ne sont pas détectés."]);
        if (!mfa) manques.Add(t["État du MFA indisponible (licence Entra ID P1 ou P2 requise) : les comptes sans MFA ne sont pas détectés."]);
        if (p.AuditEntraLicencesDisponibles == false) manques.Add(t["Noms des licences indisponibles : l'application d'audit n'a pas l'autorisation LicenseAssignment.Read.All."]);
        if (p.AuditEntraTypesBoiteDisponibles == false) manques.Add(t["Types de boîte aux lettres indisponibles : l'application d'audit n'a pas l'autorisation MailboxSettings.Read."]);
        var donnees = new
        {
            locataire = nomLocataire,
            connexionsDisponibles = connexions, mfaDisponible = mfa, manques,
            locataireAnomalies = locataire.OrderByDescending(a => a.Score).Select(a => new { cr = a.Criticite, r = t.Libre(a.Raisons) }),
            comptes = comptes.Select(c =>
            {
                var l = EntraIDModel.LibelleMfa(c);
                return new
                {
                    u = c.Upn, n = c.NomAffiche, t = t[EntraIDModel.TypeCompte(c)], e = t[EntraIDModel.LibelleEtat(c)], a = c.Actif, inv = c.Invite, adm = c.Privilegie,
                    dor = EntraIDModel.Dormant(c), dc = c.DerniereConnexion?.ToString("yyyy-MM-dd"), dcl = Connexion(c, t, c.Usage != "Inconnu"),
                    mfa = Audit.CollecteEntra.EstRessource(c) ? null : l switch { "Aucun" => 0, "Faible" => 1, "Renforcé" => 2, _ => (int?)null }, mfal = Audit.CollecteEntra.EstRessource(c) ? "–" : t[l], me = c.MethodesMfa,
                    r = c.Roles.Select(x => t[x]), ad = CompteAD(c), lic = c.Licencie, li = c.Licences, res = Audit.CollecteEntra.EstRessource(c), cr = c.Criticite, s = c.Score,
                    ra = (c.Raisons ?? "").Split(" ; ", StringSplitOptions.RemoveEmptyEntries).Select(t.Libre),
                    cre = c.Cree?.ToLocalTime().ToString("d"), mdp = c.MdpChange?.ToLocalTime().ToString("d"),
                };
            }),
            mesures = mesures.Where(m => m.Categorie == Categories.EntraID && m.Cible.Equals(nomLocataire, StringComparison.OrdinalIgnoreCase))
                .OrderBy(m => m.Jour).Select(m => new { j = m.Jour.ToString("yyyy-MM-dd"), n = m.Anomalies }),
            libelles = new Dictionary<string, object>
            {
                ["crit"] = EntraIDModel.ToutesCriticites.ToDictionary(c => c, c => t[c]),
                ["membres"] = t["Membres"], ["invites"] = t["Invités"], ["sansAnomalie"] = t["Afficher aussi les comptes sans anomalie"],
                ["anomalies"] = t["comptes en anomalie"], ["sansMfa"] = t["actifs sans MFA"], ["admins"] = t["administrateurs actifs"], ["dormants"] = t["actifs dormants"],
                ["courbe"] = t["Anomalies"], ["secCourbes"] = t["Évolution des anomalies"], ["locataireTitre"] = t["Locataire"], ["indisponible"] = t["Indisponible"],
                ["resultats"] = t["{0} compte(s) affiché(s)"], ["cliquer"] = t["Cliquez sur une ligne pour voir le détail."],
                ["raisons"] = t["Raisons"], ["methodes"] = t["Méthodes MFA"], ["ad"] = t["Compte AD"], ["cree"] = t["Créé le"], ["mdp"] = t["Mot de passe changé le"],
                ["oui"] = t["Oui"], ["non"] = t["Non"],
                ["unePoint"] = t["{0} anomalie(s) au {1} : une seule mesure pour l'instant, la courbe se construit à chaque audit quotidien."],
                ["aucunPoint"] = t["Pas encore de mesure : la courbe se construit à chaque audit quotidien."],
                ["col"] = new Dictionary<string, string>
                {
                    ["criticite"] = t["Criticité"], ["upn"] = "UPN", ["nom"] = t["Nom affiché"], ["type"] = t["Type"], ["etat"] = t["État"],
                    ["connexion"] = t["Dernière connexion"], ["mfa"] = "MFA", ["roles"] = t["Rôles"], ["licences"] = t["Licences"], ["score"] = t["Score"],
                },
            },
            csvEntetes = Entetes.Select(x => t[x]),
        };
        return ExportParc.Page(titre, t, new[] { nomLocataire }, t["comptes en anomalie (cochez la case pour voir aussi les autres)"], collecte, NomFichier("csv"),
            Convert.ToBase64String(Csv(comptes, t)), donnees, t["Rechercher (UPN, nom, rôle)"], t["Comptes Entra ID"],
            Script.Value, Empreinte.Value, t.F("Locataire : {0}", nomLocataire),
            t["Document généré par VigieAD. Liste des comptes Entra ID vulnérables : contenu sensible, ne le diffusez pas hors des équipes autorisées."]);
    }
}
