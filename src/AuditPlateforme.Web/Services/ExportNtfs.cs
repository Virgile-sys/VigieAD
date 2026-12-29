using System.Security.Cryptography;
using System.Text;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services.Audit;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Rapport HTML autonome et interactif des serveurs de fichiers (meme squelette securise que le parc : CSP par empreinte,
/// donnees JSON, script unique qui n'ecrit que via textContent). Carte des permissions : contenu sensible.
/// </summary>
public static class ExportNtfs
{
    private static readonly Lazy<string> Script = new(() =>
    {
        using var flux = typeof(ExportNtfs).Assembly.GetManifestResourceStream("Export.ntfs.js") ?? throw new InvalidOperationException("Ressource absente : ntfs.js");
        using var lecteur = new StreamReader(flux, Encoding.UTF8);
        var js = lecteur.ReadToEnd().Replace("\r\n", "\n");
        if (js.Contains("</", StringComparison.Ordinal)) throw new InvalidOperationException("ntfs.js ne doit pas contenir « </ ».");
        return js;
    });
    private static readonly Lazy<string> Empreinte = new(() => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Script.Value))));

    public static string NomFichier(IReadOnlyCollection<string> serveurs, string extension = "html")
        => "serveurs-fichiers-" + new string((serveurs.Count == 1 ? serveurs.First() : "serveurs").Where(c => char.IsLetterOrDigit(c) || c is '.' or '-').ToArray())
           + "-" + DateTime.Now.ToString("yyyyMMdd") + "." + extension;

    private static readonly string[] Entetes = { "Serveur", "Partage", "Dossier", "Héritage désactivé", "Compte ou groupe", "Droits", "Type", "Criticité", "Problème", "Raisons" };

    /// <summary>CSV des droits explicites (une ligne par entree), UTF-8 avec BOM, « ; », protege contre l'injection de formules.</summary>
    public static byte[] Csv(IEnumerable<DossierNtfs> dossiers, Traducteur t)
    {
        static string Champ(string? v)
        {
            v ??= "";
            if (v.Length > 0 && "=+-@\t\r".Contains(v[0])) v = "'" + v;
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(';', Entetes.Select(x => Champ(t[x]))));
        foreach (var d in dossiers)
            foreach (var a in d.Aces)
                sb.AppendLine(string.Join(';', new[] { d.Serveur, d.Partage, d.Chemin, t[d.HeritageCoupe ? "Oui" : "Non"], a.Compte, t[EnregistrementNtfs.DroitsLisibles(a.Droits)],
                    t[a.Type == "Deny" ? "Refuser" : "Autoriser"], a.Criticite.Length > 0 ? t[a.Criticite] : t["Conforme"], a.Libelle.Length > 0 ? t[a.Libelle] : "",
                    string.Join(" ; ", a.Motifs.Select(t.Libre)) }.Select(Champ)));
        return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
    }

    /// <summary>Rapport des serveurs donnes : pastilles serveurs et partages, compteurs cliquables, courbe, dossiers depliables.</summary>
    public static string Html(BaseDonnees db, IReadOnlyList<string> serveurs, Traducteur t, string organisation)
    {
        var dossiers = db.Dossiers.Find(d => serveurs.Contains(d.Serveur)).OrderBy(d => d.Serveur).ThenBy(d => d.Chemin, StringComparer.OrdinalIgnoreCase).ToList();
        var scans = serveurs.Select(s => db.ScansNtfs.FindById(s)).Where(s => s is not null).Select(s => s!).ToList();
        var depuis = DateTime.Today.AddDays(-90);
        var mesures = db.Mesures.Find(m => m.Jour >= depuis && m.Categorie == Categories.Permissions).ToList();
        var titre = t["Serveurs de fichiers"] + (string.IsNullOrEmpty(organisation) ? "" : " · " + organisation);
        var collecte = scans.Count > 0 ? scans.Max(s => s.Le) : (DateTime?)null;
        var index = serveurs.Select((s, i) => (s, i)).ToDictionary(x => x.s, x => x.i, StringComparer.OrdinalIgnoreCase);
        var donnees = new
        {
            serveurs = serveurs.Select(s => new
            {
                n = s,
                le = scans.FirstOrDefault(x => x.Id.Equals(s, StringComparison.OrdinalIgnoreCase))?.Le.ToLocalTime().ToString("g"),
                partages = scans.FirstOrDefault(x => x.Id.Equals(s, StringComparison.OrdinalIgnoreCase))?.Partages.Select(p => new { n = p.Nom, d = p.Dossiers }) ?? Enumerable.Empty<object>(),
            }),
            dossiers = dossiers.Select(d => new
            {
                s = index.GetValueOrDefault(d.Serveur), p = d.Partage, c = d.Chemin, h = d.HeritageCoupe, cr = d.CriticiteMax, an = d.Anomalies,
                a = d.Aces.Select(a => new
                {
                    c = a.Compte, d = t[EnregistrementNtfs.DroitsLisibles(a.Droits)], t = a.Type == "Deny" ? 1 : 0, cr = a.Criticite,
                    l = a.Libelle.Length > 0 ? t[a.Libelle] : "", m = a.Motifs.Select(t.Libre),
                }),
            }),
            mesures = ExportParc.Mesures(mesures, serveurs, Categories.Permissions),
            libelles = new Dictionary<string, object>
            {
                ["crit"] = new[] { Criticites.Critique, Criticites.Eleve, Criticites.Moyen }.ToDictionary(c => c, c => t[c]),
                ["explicites"] = t["dossiers à droits explicites"], ["anomalies"] = t["dossiers en anomalie"], ["coupes"] = t["héritage désactivé"],
                ["courbe"] = t["Anomalies"], ["tous"] = t["Tous les serveurs sélectionnés"], ["secCourbes"] = t["Évolution des anomalies"],
                ["resultats"] = t["{0} dossier(s) affiché(s)"], ["conforme"] = t["Conforme"], ["autoriser"] = t["Autoriser"], ["refuser"] = t["Refuser"],
                ["heritage"] = t["Héritage désactivé"], ["autres"] = t["+ {0} autre(s) anomalie(s)"], ["partages"] = t["Partages"], ["serveurs"] = t["Serveurs"],
                ["sansAnomalie"] = t["Afficher aussi les dossiers sans anomalie"], ["cliquer"] = t["Cliquez sur une ligne pour voir qui a accès et pourquoi."],
                ["recopie"] = t["Héritage désactivé sans nouveau droit : les droits sont recopiés du parent."],
                ["col"] = new Dictionary<string, string>
                {
                    ["criticite"] = t["Criticité"], ["probleme"] = t["Problème"], ["dossier"] = t["Dossier"], ["serveur"] = t["Serveur"], ["partage"] = t["Partage"],
                    ["entrees"] = t["Droits explicites"], ["compte"] = t["Compte ou groupe"], ["droits"] = t["Droits"], ["type"] = t["Type"], ["analyse"] = t["Analyse"],
                },
            },
            csvEntetes = Entetes.Select(x => t[x]),
        };
        return ExportParc.Page(titre, t, serveurs, t["dossiers en anomalie (cochez la case pour voir aussi les autres)"], collecte, NomFichier(serveurs, "csv"),
            Convert.ToBase64String(Csv(dossiers, t)), donnees, t["Rechercher (dossier, compte ou groupe)"], t["Dossiers à droits explicites"],
            Script.Value, Empreinte.Value, t.F("Serveurs : {0}", string.Join(", ", serveurs)),
            t["Document généré par VigieAD. Carte des permissions des serveurs de fichiers : contenu sensible, ne le diffusez pas hors des équipes autorisées."]);
    }
}
