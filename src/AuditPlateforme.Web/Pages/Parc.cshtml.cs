using System.Text;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

/// <summary>Parc informatique : tous les ordinateurs du dernier audit, pas seulement les anomalies.</summary>
public class ParcModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Traducteur _t;
    private readonly Journal _journal;
    public ParcModel(BaseDonnees db, Traducteur t, Journal journal) { _db = db; _t = t; _journal = journal; }

    [BindProperty(SupportsGet = true)] public string? Domaine { get; set; }
    /// <summary>Ancien filtre (liens du tableau de bord) : postes ou serveurs ; converti en pastilles.</summary>
    [BindProperty(SupportsGet = true)] public string? Type { get; set; }
    /// <summary>Pastilles de type cochees : postes, serveurs. Aucune = les deux.</summary>
    [BindProperty(SupportsGet = true, Name = "k")] public List<string> Types { get; set; } = new();
    public static readonly string[] TousTypes = { "postes", "serveurs" };
    [BindProperty(SupportsGet = true)] public string? Etat { get; set; }
    [BindProperty(SupportsGet = true)] public string? Bitlocker { get; set; }
    [BindProperty(SupportsGet = true)] public string? Criticite { get; set; }
    [BindProperty(SupportsGet = true)] public string? Recherche { get; set; }
    /// <summary>« inconnu » : ordinateurs sans systeme renseigne (part « Inconnu » du tableau de bord).</summary>
    [BindProperty(SupportsGet = true)] public string? Systeme { get; set; }
    [BindProperty(SupportsGet = true)] public string? Tri { get; set; }
    [BindProperty(SupportsGet = true)] public string? Sens { get; set; }
    /// <summary>Masquer les ordinateurs desactives dans l'annuaire.</summary>
    [BindProperty(SupportsGet = true)] public bool Masquer { get; set; }
    /// <summary>Domaines coches ; sans le marqueur f : tous (ou celui de l'ancien lien Domaine).</summary>
    [BindProperty(SupportsGet = true, Name = "c")] public List<string> Choix { get; set; } = new();
    [BindProperty(SupportsGet = true, Name = "f")] public bool Filtre { get; set; }
    public HashSet<string> Selection { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public static readonly string[] Tris = { "nom", "domaine", "systeme", "etat", "connexion", "bitlocker", "criticite", "score" };
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNo { get; set; } = 1;

    /// <summary>Resultats par page : 0 = tous (plafonne a Plafond pour garder la page utilisable).</summary>
    [BindProperty(SupportsGet = true, Name = "n")] public int ParPage { get; set; } = 100;
    public static readonly int[] TaillesPage = { 50, 100, 250, 500, 1000, 0 };
    public const int Plafond = 10000;
    public int Taille => ParPage == 0 ? Plafond : ParPage;
    public List<string> Domaines { get; private set; } = new();
    public List<Poste> Lignes { get; private set; } = new();
    public int Total { get; private set; }
    public int Pages { get; private set; }
    public DateTime? CollecteLe { get; private set; }
    public (int Total, int Actifs, int SansBitlocker, int Obsoletes, int Serveurs) Resume { get; private set; }

    /// <param name="tousTypes">Ignore les pastilles de type (export HTML : elles y sont reprises, cochees a l'identique).</param>
    private List<Poste> Filtrer(bool tousTypes = false)
    {
        Domaines = _db.Postes.Query().Select(x => x.Cible).ToEnumerable().Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
        Types = Types.Where(TousTypes.Contains).Distinct().ToList();
        if (Types.Count == 0) Types = Type is "postes" or "serveurs" ? new() { Type } : TousTypes.ToList();
        Type = null;
        IEnumerable<string> choisis = Filtre ? Choix : Domaine is not null ? new[] { Domaine } : Domaines;
        Selection = new HashSet<string>(choisis.Where(x => Domaines.Contains(x, StringComparer.OrdinalIgnoreCase)), StringComparer.OrdinalIgnoreCase);
        if (!Tris.Contains(Tri)) Tri = "nom";
        if (Sens != "desc") Sens = "asc";
        if (Selection.Count == 0) return new();
        var doms = Selection.ToList();
        var tous = _db.Postes.Find(x => doms.Contains(x.Cible)).ToList();
        CollecteLe = tous.Count > 0 ? tous.Max(x => x.CollecteLe) : null;
        Resume = (tous.Count, tous.Count(x => x.Actif), tous.Count(x => x.Actif && !x.Serveur && !x.BitLocker),
            tous.Count(x => x.Actif && x.SystemeObsolete), tous.Count(x => x.Serveur));

        IEnumerable<Poste> q = tous;
        if (Masquer) q = q.Where(x => x.Actif);
        if (Types.Count == 1 && !tousTypes) q = Types[0] == "serveurs" ? q.Where(x => x.Serveur) : q.Where(x => !x.Serveur);
        q = Etat switch
        {
            "actifs" => q.Where(x => x.Actif && x.Usage == "Actif"),
            "inactifs" => q.Where(x => x.Actif && x.Usage == "Inactif"),
            "obsoletes" => q.Where(x => x.Actif && x.Usage == "Obsolete"),
            "desactives" => q.Where(x => !x.Actif),
            _ => q,
        };
        q = Bitlocker switch { "oui" => q.Where(x => x.BitLocker), "non" => q.Where(x => !x.BitLocker && !x.Serveur), _ => q };
        if (Systeme == "inconnu") q = q.Where(x => string.IsNullOrWhiteSpace(x.Systeme));
        if (Criticite == "sans") q = q.Where(x => !Criticites.EstAnomalie(x.Criticite)); // lien « Sans anomalie » du tableau de bord
        else if (!string.IsNullOrEmpty(Criticite)) q = q.Where(x => x.Criticite == Criticite);
        if (!string.IsNullOrWhiteSpace(Recherche))
        {
            var r = Recherche.Trim();
            bool C(string? v) => v?.Contains(r, StringComparison.OrdinalIgnoreCase) == true;
            q = q.Where(x => C(x.Nom) || C(x.NomDns) || C(x.Systeme) || C(x.Emplacement) || C(x.Description));
        }
        var desc = Sens == "desc";
        IOrderedEnumerable<Poste> Par<TK>(Func<Poste, TK> cle, IComparer<TK>? cmp = null)
            => desc ? q.OrderByDescending(cle, cmp) : q.OrderBy(cle, cmp);
        var o = Tri switch
        {
            "domaine" => Par(x => x.Cible, StringComparer.OrdinalIgnoreCase),
            "systeme" => Par(x => x.Systeme ?? "", StringComparer.OrdinalIgnoreCase),
            "etat" => Par(x => x.Actif ? x.Usage : "Desactive", StringComparer.OrdinalIgnoreCase),
            "connexion" => Par(x => x.DerniereConnexion ?? DateTime.MinValue),
            "bitlocker" => Par(x => x.Serveur ? 2 : x.BitLocker ? 1 : 0),
            "criticite" => Par(x => RangCriticite(x.Criticite)),
            "score" => Par(x => x.Score),
            _ => Par(x => x.Nom, StringComparer.OrdinalIgnoreCase),
        };
        q = o.ThenBy(x => x.Nom, StringComparer.OrdinalIgnoreCase);
        return q.ToList();
    }

    private static int RangCriticite(string c) => c switch
    {
        Criticites.Critique => 5, Criticites.Eleve => 4, Criticites.Moyen => 3, Criticites.Faible => 2, Criticites.Info => 1, _ => 0,
    };

    public void OnGet()
    {
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        var l = Filtrer();
        Total = l.Count;
        if (!TaillesPage.Contains(ParPage)) ParPage = 100;
        Pages = Math.Max(1, (Total + Taille - 1) / Taille);
        PageNo = Math.Clamp(PageNo, 1, Pages);
        Lignes = l.Skip((PageNo - 1) * Taille).Take(Taille).ToList();
    }

    /// <summary>Export CSV (Excel) de la selection, protege contre l'injection de formules.</summary>
    public IActionResult OnGetCsv()
    {
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        var l = Filtrer();
        _journal.Ecrire("Export du parc informatique", $"Format CSV : {l.Count} ordinateur(s)");
        return File(ExportParc.Csv(l, _t), "text/csv; charset=utf-8", ExportParc.NomFichier("csv", Selection));
    }

    /// <summary>Export HTML autonome (un seul fichier, CSV inclus), telecharge en piece jointe.</summary>
    public IActionResult OnGetHtml()
    {
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        var l = Filtrer(tousTypes: true);
        var depuis = DateTime.Today.AddDays(-90);
        var mesures = _db.Mesures.Find(m => m.Jour >= depuis).ToList();
        _journal.Ecrire("Export du parc informatique", $"Format HTML : {l.Count} ordinateur(s)");
        var html = ExportParc.Html(l, _t, _db.LireParametres().NomOrganisation, DescriptionFiltres(sansType: true), Selection.OrderBy(x => x).ToList(), mesures, Types);
        return File(System.Text.Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", ExportParc.NomFichier("html", Selection));
    }

    /// <summary>Filtres appliques, en clair (en-tete de l'export HTML).</summary>
    private string DescriptionFiltres(bool sansType = false)
    {
        var f = new List<string>();
        if (Types.Count == 1 && !sansType) f.Add(_t[Types[0] == "postes" ? "Postes" : "Serveurs"]);
        if (Etat is not null) f.Add(_t[Etat switch { "actifs" => "Actif", "inactifs" => "Inactif", "obsoletes" => "Obsolète", "desactives" => "Désactivé", _ => "Tous" }]);
        if (Masquer) f.Add(_t["désactivés masqués"]);
        if (Bitlocker is "oui" or "non") f.Add("BitLocker : " + _t[Bitlocker == "oui" ? "Clé présente" : "Sans clé (postes)"]);
        if (!string.IsNullOrEmpty(Criticite)) f.Add(_t[Criticite == "sans" ? "Sans anomalie" : Criticite]);
        if (Systeme == "inconnu") f.Add(_t["Système inconnu"]);
        if (!string.IsNullOrWhiteSpace(Recherche)) f.Add("« " + Recherche + " »");
        return f.Count == 0 ? _t["sans filtre"] : _t.F("filtres : {0}", string.Join(", ", f));
    }

    /// <summary>Lien conservant tous les filtres (pages, tri, export).</summary>
    public string Lien(int page = 1, string? tri = null, string? sens = null, string? handler = null)
    {
        var qs = new List<KeyValuePair<string, string?>> { new("f", "true") };
        qs.AddRange(Selection.Select(x => new KeyValuePair<string, string?>("c", x)));
        void Aj(string k, string? v) { if (!string.IsNullOrEmpty(v)) qs.Add(new(k, v)); }
        qs.AddRange(Types.Select(x => new KeyValuePair<string, string?>("k", x))); Aj("Etat", Etat); if (Masquer) Aj("Masquer", "true"); Aj("Bitlocker", Bitlocker); Aj("Criticite", Criticite); Aj("Recherche", Recherche); if (Systeme == "inconnu") Aj("Systeme", Systeme);
        if (ParPage != 100) Aj("n", ParPage.ToString());
        Aj("Tri", tri ?? Tri); Aj("Sens", sens ?? Sens);
        if (page > 1) Aj("p", page.ToString());
        if (handler is not null) Aj("handler", handler);
        return Url.Page("/Parc")! + Microsoft.AspNetCore.Http.QueryString.Create(qs);
    }

    /// <summary>En-tete de colonne : tri sur la colonne, second clic = sens inverse (dates et scores : decroissant d'abord).</summary>
    public string LienTri(string colonne)
    {
        var premier = colonne is "connexion" or "score" or "criticite" ? "desc" : "asc";
        var sens = Tri == colonne ? (Sens == "asc" ? "desc" : "asc") : premier;
        return Lien(1, colonne, sens);
    }

    public string Fleche(string colonne) => Tri != colonne ? "" : Sens == "desc" ? " ▼" : " ▲";
}
