using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Exports du parc informatique : CSV (Excel) et page HTML autonome qui embarque ce CSV.
/// La page HTML est un fichier unique (piece jointe du rapport par mail) : aucune ressource externe, un seul script
/// autorise par son empreinte (CSP), donnees en JSON. Le CSV y est un lien data: telechargeable, meme sans JavaScript.
/// </summary>
public static class ExportParc
{
    /// <summary>Parc actif des domaines donnes, sans les ordinateurs desactives (contenu joint au rapport par mail).</summary>
    public static List<Poste> PourRapport(BaseDonnees db)
    {
        var domaines = db.Domaines.Find(d => d.Actif).Select(d => d.Nom).ToList();
        return db.Postes.Find(x => domaines.Contains(x.Cible)).Where(x => x.Actif)
            .OrderBy(x => x.Cible).ThenBy(x => x.Nom, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static string NomFichier(string extension, IReadOnlyCollection<string> domaines)
        => "parc-" + new string((domaines.Count == 1 ? domaines.First() : "domaines").Where(c => char.IsLetterOrDigit(c) || c is '.' or '-').ToArray())
           + "-" + DateTime.Now.ToString("yyyyMMdd") + "." + extension;

    private static string Usage(string u) => u switch { "Desactive" => "Désactivé", "Obsolete" => "Obsolète", _ => u };
    private static string Etat(Poste x) => x.Actif ? Usage(x.Usage) : "Désactivé";

    /// <summary>CSV UTF-8 avec BOM (Excel), separateur « ; », protege contre l'injection de formules.</summary>
    public static byte[] Csv(IEnumerable<Poste> postes, Traducteur t)
    {
        static string Champ(string? v)
        {
            v ??= "";
            if (v.Length > 0 && "=+-@\t\r".Contains(v[0])) v = "'" + v;
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(';', new[] { "Domaine", "Nom", "Nom DNS", "Système", "Version", "Type", "Activé", "Usage", "Dernière connexion", "Créé le",
            "BitLocker", "Criticité", "Score", "Raisons", "Emplacement", "Description" }.Select(x => Champ(t[x]))));
        foreach (var x in postes)
            sb.AppendLine(string.Join(';', new[] { x.Cible, x.Nom, x.NomDns, x.Systeme, x.VersionSysteme, t[x.Serveur ? "Serveur" : "Poste"],
                t[x.Actif ? "Oui" : "Non"], t[Usage(x.Usage)], x.DerniereConnexion?.ToLocalTime().ToString("yyyy-MM-dd HH:mm"), x.Cree?.ToLocalTime().ToString("yyyy-MM-dd"),
                t[x.BitLocker ? "Oui" : "Non"], t[x.Criticite], x.Score.ToString(), t.Libre(x.Raisons), x.Emplacement, x.Description }.Select(Champ)));
        return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
    }

    private static readonly JsonSerializerOptions OptionsJson = new()
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Create(System.Text.Unicode.UnicodeRanges.All),
    };

    internal static readonly Lazy<string> Script = new(() =>
    {
        using var flux = typeof(ExportParc).Assembly.GetManifestResourceStream("Export.liste.js") ?? throw new InvalidOperationException("Ressource absente : liste.js");
        using var lecteur = new StreamReader(flux, Encoding.UTF8);
        var js = lecteur.ReadToEnd().Replace("\r\n", "\n");
        if (js.Contains("</", StringComparison.Ordinal)) throw new InvalidOperationException("liste.js ne doit pas contenir « </ ».");
        return js;
    });
    private static readonly Lazy<string> EmpreinteScript = new(() => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Script.Value))));

    private const string Style =
        ":root{--accent:#2563eb;--texte:#1f2937;--doux:#6b7280;--bord:#e5e7eb;--c1:#257de0;--c2:#f47230}" +
        "body{font-family:'Segoe UI',Roboto,Arial,sans-serif;font-size:13px;color:var(--texte);background:#f4f6f9;margin:0;padding:24px}" +
        "h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:0 0 8px}.doux{color:var(--doux);font-weight:normal}" +
        ".carte{background:#fff;border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,.08);padding:16px 20px;margin:0 0 16px;min-width:0}" +
        ".barre{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:16px 0}" +
        "button{font:inherit;cursor:pointer}button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid #93c5fd;outline-offset:1px}" +
        ".puce{padding:5px 12px;border-radius:16px;border:1px solid #d1d5db;background:#fff;color:var(--doux)}" +
        ".separateur{color:#d1d5db;margin:0 4px}" +
        ".puce.on{background:#eff6ff;border-color:var(--accent);color:#1d4ed8;font-weight:600}" +
        "input[type=search]{padding:6px 10px;border:1px solid #d1d5db;border-radius:6px;min-width:380px;font:inherit}" +
        "#tuiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}" +
        ".tuile{text-align:left;background:#fff;border:1px solid var(--bord);border-radius:10px;padding:12px 16px;color:var(--texte)}" +
        ".tuile:hover{border-color:#93c5fd}.tuile.on{border-color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent);background:#eff6ff}" +
        ".tuile b{display:block;font-size:24px}.tuile span{color:var(--doux)}" +
        ".grille{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(420px,100%),1fr));gap:16px}" +
        ".legende{display:flex;gap:16px;font-size:12px;margin-bottom:4px}.legende span{display:inline-flex;align-items:center;gap:6px}" +
        ".pastille{display:inline-block;width:10px;height:10px;border-radius:50%}.pastille.c1{background:var(--c1)}.pastille.c2{background:var(--c2)}" +
        ".graphe{position:relative}.graphe svg{width:100%;height:auto;display:block}" +
        ".graphe .grille{stroke:#eef0f3;stroke-width:1}.graphe .axe{fill:var(--doux);font-size:11px}" +
        ".graphe .trace{fill:none;stroke-width:2;stroke-linejoin:round;stroke-linecap:round}.trace.c1{stroke:var(--c1)}.trace.c2{stroke:var(--c2)}" +
        ".graphe .point{stroke:#fff;stroke-width:2}.point.c1{fill:var(--c1)}.point.c2{fill:var(--c2)}" +
        ".graphe .etiquette{fill:var(--texte);font-size:12px}.graphe .reticule{stroke:#9ca3af;stroke-width:1;visibility:hidden}.graphe .zone{fill:transparent;cursor:crosshair}" +
        ".bulle{position:absolute;pointer-events:none;background:#fff;border:1px solid var(--bord);border-radius:6px;box-shadow:0 2px 8px rgba(0,0,0,.12);padding:6px 10px;font-size:12px;white-space:nowrap}" +
        ".bulle div{display:flex;align-items:center;gap:6px}" +
        ".camembert{display:flex;gap:20px;align-items:center;flex-wrap:wrap}.camembert svg{width:180px;height:180px;flex-shrink:0}" +
        ".camembert path{stroke:#fff;stroke-width:2}.camembert path:hover{opacity:.85}.camembert .anneau{fill:none;stroke-width:30}" +
        ".camembert .total{font-size:28px;font-weight:700;fill:var(--texte)}.camembert .sous{font-size:12px;fill:var(--doux)}" +
        ".p1{fill:#257de0;stroke:#257de0;background:#257de0}.p2{fill:#f47230;stroke:#f47230;background:#f47230}.p3{fill:#00b894;stroke:#00b894;background:#00b894}" +
        ".p4{fill:#f2a600;stroke:#f2a600;background:#f2a600}.p5{fill:#ee7fac;stroke:#ee7fac;background:#ee7fac}.p6{fill:#008a17;stroke:#008a17;background:#008a17}" +
        ".pa{fill:#9ca3af;stroke:#9ca3af;background:#9ca3af}.pi{fill:#d1d5db;stroke:#d1d5db;background:#d1d5db}.camembert path.p1,.camembert path.p2,.camembert path.p3,.camembert path.p4,.camembert path.p5,.camembert path.p6,.camembert path.pa,.camembert path.pi{stroke:#fff}" +
        "ul.parts{list-style:none;padding:0;margin:0;flex:1;min-width:200px;max-width:480px}" +
        "ul.parts li{display:grid;grid-template-columns:14px 1fr auto 52px;gap:8px;align-items:center;padding:3px 0;border-bottom:1px solid #f3f4f6}" +
        "ul.parts .carre{width:12px;height:12px;border-radius:3px;display:inline-block}ul.parts li span.doux{text-align:right}" +
        "a.bouton{display:inline-block;background:var(--accent);color:#fff;text-decoration:none;border-radius:6px;padding:8px 16px;font-weight:600}" +
        ".entete{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:8px}" +
        ".defile{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--bord);vertical-align:top}" +
        "th{background:#f9fafb;position:sticky;top:0}button.tri{background:none;border:0;padding:0;font-weight:600;color:var(--texte);white-space:nowrap}button.tri:hover{color:var(--accent)}" +
        "code{font-family:Consolas,monospace}.badge{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;background:#e5e7eb}" +
        ".type-Administrateur{background:#ede9fe;color:#5b21b6}.type-Service{background:#e0f2fe;color:#075985}.type-Utilisateur{background:#dcfce7;color:#166534}.type-aucun{background:#f3f4f6;color:#6b7280}" +
        ".CRITIQUE{background:#fee2e2;color:#991b1b}.ELEVE{background:#ffedd5;color:#9a3412}.MOYEN{background:#fef9c3;color:#854d0e}.A_NETTOYER{background:#ede9fe;color:#5b21b6}tr.detail dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 12px;margin:0}tr.detail dt{font-weight:600}tr.detail dd{margin:0}.non{background:#fee2e2;color:#991b1b}.oui{background:#dcfce7;color:#166534}" +
        ".alerte{background:#fff7ed;border:1px solid #fdba74;border-radius:8px;padding:10px 14px;margin:16px 0}" +
        "tr.cliquable{cursor:pointer}tr.cliquable:hover{background:#f9fafb}tr.ouvert{background:#eff6ff}tr.detail>td{background:#f8fafc;padding:8px 16px}" +
        "tr.detail table{background:#fff;border:1px solid var(--bord);border-radius:6px}.oui{background:#dcfce7;color:#166534}.info{background:#dbeafe;color:#1e40af}" +
        ".pastille.c3,.point.c3{background:#00b894;fill:#00b894}.trace.c3{stroke:#00b894}code{font-size:12px}" +
        "details.section{margin-bottom:8px}details.section>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:10px;padding:6px 0;margin-bottom:12px;border-bottom:1px solid var(--bord)}" +
        "details.section>summary::-webkit-details-marker{display:none}details.section>summary::before{content:'\\25B8';color:var(--doux);font-size:14px;width:14px;transition:transform .15s}" +
        "details.section[open]>summary::before{transform:rotate(90deg)}h2.titre-section{margin:0;font-size:16px}details.section>summary:hover h2{color:var(--accent)}" +
        "details.section>summary:focus-visible{outline:2px solid #93c5fd}" +
        "button.lien{background:none;border:0;padding:0;margin-top:10px;color:var(--accent);text-decoration:underline}button.lien:hover{color:#1d4ed8}" +
        "@media (max-width:640px){body{padding:12px}input[type=search]{min-width:0;width:100%}.barre{gap:8px}#tuiles{grid-template-columns:repeat(2,1fr)}" +
        ".camembert{justify-content:center}.camembert svg{width:150px;height:150px}ul.parts{min-width:0;width:100%}h1{font-size:18px}}" +
        "@media print{details.section>summary::before{display:none}a.bouton,.barre,.bulle{display:none}body{background:#fff;padding:0}.carte{box-shadow:none;break-inside:avoid}}";

    /// <summary>
    /// Page HTML autonome et interactive (piece jointe du rapport par mail) : pastilles de domaines, recherche, compteurs cliquables,
    /// courbes et camemberts des domaines selectionnes, tableau triable et CSV de la selection.
    /// Securite : aucune ressource externe ; les donnees sont un bloc JSON (jamais interprete comme du HTML : le serialiseur echappe &lt; &gt; &amp;)
    /// lu par un unique script en ligne autorise par son empreinte SHA-256 dans la CSP ; le script n'ecrit que via textContent.
    /// Sans JavaScript (ou si la messagerie le bloque), le lien CSV complet reste utilisable.
    /// </summary>
    public static string Html(IReadOnlyList<Poste> postes, Traducteur t, string organisation, string filtres, IReadOnlyCollection<string> domaines, IEnumerable<Mesure> mesures, IReadOnlyCollection<string>? types = null)
    {
        var nomCsv = NomFichier("csv", domaines);
        var csv = Convert.ToBase64String(Csv(postes, t));
        var collecte = postes.Count > 0 ? postes.Max(x => x.CollecteLe) : (DateTime?)null;
        var titre = t["Parc informatique"] + (string.IsNullOrEmpty(organisation) ? "" : " · " + organisation);

        var donnees = new
        {
            mode = "parc",
            // Pastilles de type cochees a l'ouverture (celles de la page Parc au moment de l'export).
            types = (types is { Count: > 0 } ? types : new[] { "postes", "serveurs" }).ToList(),
            domaines = domaines.OrderBy(d => d).ToList(),
            postes = postes.Select(x => new
            {
                d = x.Cible, n = x.Nom, dns = x.NomDns, s = x.Systeme, v = x.VersionSysteme, srv = x.Serveur, obs = x.SystemeObsolete,
                a = x.Actif, u = x.Usage, c = x.DerniereConnexion?.ToLocalTime().ToString("yyyy-MM-dd"),
                cx = x.DerniereConnexion?.ToLocalTime().ToString("yyyy-MM-dd HH:mm"), cree = x.Cree?.ToLocalTime().ToString("yyyy-MM-dd"),
                bl = x.BitLocker, cr = x.Criticite, sc = x.Score, r = t.Libre(x.Raisons), e = x.Emplacement, desc = x.Description,
            }),
            mesures = Mesures(mesures, domaines, Categories.Ordinateurs),
            libelles = new Dictionary<string, object>
            {
                ["ordinateurs"] = t["ordinateurs"], ["actives"] = t["activés"], ["serveurs"] = t["serveurs"],
                ["sansCle"] = t["postes actifs sans clé BitLocker"], ["obsoletes"] = t["systèmes obsolètes"], ["anomalies"] = t["anomalies"],
                ["cat"] = new Dictionary<string, string> { ["Utilisateurs"] = t["Utilisateurs"], ["Ordinateurs"] = t["Ordinateurs"] },
                ["autres"] = t["Autres"], ["inconnu"] = t["Inconnu"], ["systemes"] = t["systèmes des ordinateurs actifs"], ["actifs"] = t["actifs"],
                ["tousDomaines"] = t["Tous les domaines sélectionnés"],
                ["col"] = new Dictionary<string, string>
                {
                    ["domaine"] = t["Domaine"], ["nom"] = t["Nom"], ["systeme"] = t["Système"], ["etat"] = t["État"], ["connexion"] = t["Dernière connexion"],
                    ["criticite"] = t["Criticité"], ["score"] = t["Score"], ["emplacement"] = t["Emplacement"], ["raisons"] = t["Raisons"],
                },
                ["serveur"] = t["Serveur"], ["poste"] = t["Poste"], ["obsolete"] = t["Obsolète"], ["jamais"] = t["Jamais"], ["oui"] = t["Oui"], ["non"] = t["Non"],
                ["usage"] = new Dictionary<string, string> { ["Actif"] = t["Actif"], ["Inactif"] = t["Inactif"], ["Obsolete"] = t["Obsolète"], ["Desactive"] = t["Désactivé"] },
                ["crit"] = new[] { Criticites.Critique, Criticites.Eleve, Criticites.Moyen, Criticites.ANettoyer, Criticites.Faible, Criticites.Info }.ToDictionary(c => c, c => t[c]),
                ["resultats"] = t["{0} ordinateur(s) affiché(s)"],
                ["secCourbes"] = t["Évolution des anomalies"], ["secSystemes"] = t["Systèmes d'exploitation"],
                ["blAvec"] = t["Clé BitLocker présente"], ["blSans"] = t["Sans clé BitLocker"], ["postesCourt"] = t["postes"],
                ["voirSansCle"] = t["Voir les postes sans clé BitLocker"],
                ["typesLib"] = new Dictionary<string, string> { ["postes"] = t["Postes"], ["serveurs"] = t["Serveurs"] },
            },
            csvEntetes = new[] { "Domaine", "Nom", "Nom DNS", "Système", "Version", "Type", "Activé", "Usage", "Dernière connexion", "Créé le",
                "BitLocker", "Criticité", "Score", "Raisons", "Emplacement", "Description" }.Select(x => t[x]),
        };
        return Page(titre, t, domaines, filtres, collecte, nomCsv, csv, donnees, t["Rechercher (nom, système, emplacement, description)"], t["Liste des ordinateurs"]);
    }

    /// <summary>Libelles communs aux exports interactifs (parc et utilisateurs).</summary>
    internal static Dictionary<string, object> LibellesCommuns(Traducteur t) => new()
    {
        ["actives"] = t["activés"], ["anomalies"] = t["anomalies"],
        ["cat"] = new Dictionary<string, string> { ["Utilisateurs"] = t["Utilisateurs"], ["Ordinateurs"] = t["Ordinateurs"] },
        ["autres"] = t["Autres"], ["inconnu"] = t["Inconnu"], ["actifs"] = t["actifs"], ["tousDomaines"] = t["Tous les domaines sélectionnés"],
        ["jamais"] = t["Jamais"], ["oui"] = t["Oui"], ["non"] = t["Non"],
        ["usage"] = new Dictionary<string, string> { ["Actif"] = t["Actif"], ["Inactif"] = t["Inactif"], ["Obsolete"] = t["Obsolète"], ["Desactive"] = t["Désactivé"], ["Jamais utilise"] = t["Jamais utilisé"], ["Secours"] = t["Compte de secours"] },
        ["crit"] = new[] { Criticites.Critique, Criticites.Eleve, Criticites.Moyen, Criticites.ANettoyer, Criticites.Faible, Criticites.Info }.ToDictionary(c => c, c => t[c]),
    };

    /// <summary>Mesures des domaines exportes, rattachees au nom de domaine affiche (comparaison insensible a la casse).</summary>
    internal static IEnumerable<object> Mesures(IEnumerable<Mesure> mesures, IReadOnlyCollection<string> domaines, params string[] categories)
    {
        var parNom = domaines.ToDictionary(d => d, d => d, StringComparer.OrdinalIgnoreCase);
        return mesures.Where(m => categories.Contains(m.Categorie) && parNom.ContainsKey(m.Cible))
            .OrderBy(m => m.Jour).Select(m => new { d = parNom[m.Cible], cat = m.Categorie, j = m.Jour.ToString("yyyy-MM-dd"), n = m.Anomalies });
    }

    /// <summary>Squelette commun des exports HTML interactifs : CSP par empreinte, donnees JSON, script unique, CSV complet sans JavaScript.</summary>
    internal static string Page(string titre, Traducteur t, IReadOnlyCollection<string> domaines, string filtres, DateTime? collecte,
        string nomCsv, string csv, object donnees, string placeholder, string titreListe, string? script = null, string? empreinte = null, string? enteteCibles = null, string? avertissement = null)
    {
        script ??= Script.Value;
        empreinte ??= EmpreinteScript.Value;
        static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        // L'encodeur echappe toujours < > & ' " + ` en \uXXXX : le bloc JSON ne peut pas sortir de sa balise. Les lettres accentuees restent lisibles (taille).
        var json = JsonSerializer.Serialize(donnees, OptionsJson);

        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html>\n<html lang=\"").Append(Traducteur.Anglais ? "en" : "fr").Append("\"><head><meta charset=\"utf-8\">")
          .Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'sha256-").Append(empreinte)
          .Append("'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">")
          .Append("<meta name=\"referrer\" content=\"no-referrer\">")
          .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>").Append(E(titre)).Append("</title><style>")
          .Append(Style).Append("</style></head><body>");
        sb.Append("<h1>").Append(E(titre)).Append("</h1><div class=\"doux\">")
          .Append(E(enteteCibles ?? t.F("Domaines : {0}", string.Join(", ", domaines)))).Append(" · ").Append(E(filtres));
        if (collecte is { } c) sb.Append(" · ").Append(E(t.F("audit du {0}", c.ToLocalTime().ToString("g"))));
        sb.Append(" · ").Append(E(t.F("export du {0}", DateTime.Now.ToString("g")))).Append("</div>");

        sb.Append("<noscript><div class=\"alerte\">").Append(E(t["Les graphiques, les filtres et le tri nécessitent JavaScript : ouvrez ce fichier dans un navigateur (Edge, Chrome, Firefox). Le CSV complet reste téléchargeable ci-dessous."]))
          .Append("</div></noscript>");
        sb.Append("<div class=\"carte\"><a class=\"bouton\" download=\"").Append(E(nomCsv)).Append("\" href=\"data:text/csv;charset=utf-8;base64,").Append(csv).Append("\">")
          .Append(E(t["Télécharger le CSV complet (Excel)"])).Append("</a> <span class=\"doux\">")
          .Append(E(t["Le fichier CSV est contenu dans cette page : aucun accès à la plateforme n'est nécessaire."])).Append("</span></div>");

        sb.Append("<div id=\"interactif\" hidden><div class=\"barre\"><div id=\"pastilles\" class=\"barre\" style=\"margin:0\"></div>")
          .Append("<input type=\"search\" id=\"recherche\" placeholder=\"").Append(E(placeholder)).Append("\" aria-label=\"")
          .Append(E(t["Rechercher"])).Append("\"></div><div id=\"tuiles\"></div><div id=\"graphiques\"></div>")
          .Append("<details class=\"section\" id=\"section-liste\" open><summary><h2 class=\"titre-section\">").Append(E(titreListe)).Append("</h2></summary>")
          .Append("<div class=\"carte\"><div class=\"entete\"><strong id=\"compte\"></strong><a class=\"bouton\" id=\"csv\" download=\"").Append(E(nomCsv)).Append("\" href=\"#\">")
          .Append(E(t["Télécharger la sélection (CSV)"])).Append("</a></div><div class=\"defile\"><table id=\"tableau\"></table></div></div></details></div>");

        sb.Append("<p class=\"doux\">").Append(E(avertissement ?? t["Document généré par VigieAD. Contient l'inventaire interne : ne le diffusez pas hors des équipes autorisées."])).Append("</p>");
        sb.Append("<script type=\"application/json\" id=\"donnees\">").Append(json).Append("</script>");
        sb.Append("<script>").Append(script).Append("</script></body></html>");
        return sb.ToString();
    }
}
