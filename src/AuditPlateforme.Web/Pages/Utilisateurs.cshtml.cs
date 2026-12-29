using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

/// <summary>Comptes utilisateurs : tous les comptes du dernier audit, pas seulement les anomalies (meme ergonomie que le parc).</summary>
public class UtilisateursModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Traducteur _t;
    private readonly Journal _journal;
    public UtilisateursModel(BaseDonnees db, Traducteur t, Journal journal) { _db = db; _t = t; _journal = journal; }

    [BindProperty(SupportsGet = true)] public string? Type { get; set; }
    [BindProperty(SupportsGet = true)] public string? Etat { get; set; }
    /// <summary>Type de compte deduit de l'OU : Administrateur, Service, Utilisateur ou « aucun » (non classe).</summary>
    [BindProperty(SupportsGet = true)] public string? Categorie { get; set; }
    public bool ClassementConfigure { get; private set; }
    [BindProperty(SupportsGet = true)] public string? MotDePasse { get; set; }
    [BindProperty(SupportsGet = true)] public string? Criticite { get; set; }
    [BindProperty(SupportsGet = true)] public string? Recherche { get; set; }
    [BindProperty(SupportsGet = true)] public string? Tri { get; set; }
    [BindProperty(SupportsGet = true)] public string? Sens { get; set; }
    /// <summary>Masquer les comptes desactives dans l'annuaire.</summary>
    [BindProperty(SupportsGet = true)] public bool Masquer { get; set; }
    /// <summary>Domaines coches ; sans le marqueur f : tous.</summary>
    [BindProperty(SupportsGet = true, Name = "c")] public List<string> Choix { get; set; } = new();
    [BindProperty(SupportsGet = true, Name = "f")] public bool Filtre { get; set; }
    public HashSet<string> Selection { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public static readonly string[] Tris = { "identifiant", "domaine", "nom", "type", "etat", "connexion", "motdepasse", "privilegie", "criticite", "score" };
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNo { get; set; } = 1;

    /// <summary>Resultats par page : 0 = tous (plafonne a Plafond pour garder la page utilisable).</summary>
    [BindProperty(SupportsGet = true, Name = "n")] public int ParPage { get; set; } = 100;
    public static readonly int[] TaillesPage = { 50, 100, 250, 500, 1000, 0 };
    public const int Plafond = 10000;
    public int Taille => ParPage == 0 ? Plafond : ParPage;
    public List<string> Domaines { get; private set; } = new();
    public List<CompteUtilisateur> Lignes { get; private set; } = new();
    public int Total { get; private set; }
    public int Pages { get; private set; }
    public DateTime? CollecteLe { get; private set; }
    public (int Total, int Actifs, int Privilegies, int Dormants, int SansExpiration) Resume { get; private set; }

    public static bool Dormant(CompteUtilisateur x) => x.Actif && x.Usage is "Inactif" or "Obsolete" or "Jamais utilise";

    private List<CompteUtilisateur> Filtrer()
    {
        Domaines = _db.Utilisateurs.Query().Select(x => x.Cible).ToEnumerable().Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
        IEnumerable<string> choisis = Filtre ? Choix : Domaines;
        Selection = new HashSet<string>(choisis.Where(x => Domaines.Contains(x, StringComparer.OrdinalIgnoreCase)), StringComparer.OrdinalIgnoreCase);
        if (!Tris.Contains(Tri)) Tri = "identifiant";
        if (Sens != "desc") Sens = "asc";
        if (Selection.Count == 0) return new();
        var doms = Selection.ToList();
        var classement = new ClassementComptes(_db.LireParametres());
        ClassementConfigure = classement.Configure;
        var tous = classement.Appliquer(_db.Utilisateurs.Find(x => doms.Contains(x.Cible)).ToList());
        CollecteLe = tous.Count > 0 ? tous.Max(x => x.CollecteLe) : null;
        Resume = (tous.Count, tous.Count(x => x.Actif), tous.Count(x => x.Actif && x.Privilegie), tous.Count(Dormant), tous.Count(x => x.Actif && x.MdpNExpireJamais));

        IEnumerable<CompteUtilisateur> q = tous;
        if (Masquer) q = q.Where(x => x.Actif);
        q = Type switch { "privilegies" => q.Where(x => x.Privilegie), "standard" => q.Where(x => !x.Privilegie), _ => q };
        if (Categorie == "aucun") q = q.Where(x => x.Type == "");
        else if (ClassementComptes.Types.Contains(Categorie)) q = q.Where(x => x.Type == Categorie);
        q = Etat switch
        {
            "actifs" => q.Where(x => x.Actif && x.Usage == "Actif"),
            "secours" => q.Where(x => x.Actif && x.Usage == "Secours"),
            "inactifs" => q.Where(x => x.Actif && x.Usage == "Inactif"),
            "obsoletes" => q.Where(x => x.Actif && x.Usage == "Obsolete"),
            "jamais" => q.Where(x => x.Actif && x.Usage == "Jamais utilise"),
            "dormants" => q.Where(Dormant),
            "desactives" => q.Where(x => !x.Actif),
            _ => q,
        };
        var ilYaUnAn = DateTime.UtcNow.AddDays(-365);
        q = MotDePasse switch
        {
            "sansexpiration" => q.Where(x => x.MdpNExpireJamais),
            "ancien" => q.Where(x => x.MdpChange is null || x.MdpChange < ilYaUnAn),
            "spn" => q.Where(x => x.Spn),
            _ => q,
        };
        if (Criticite == "sans") q = q.Where(x => !Criticites.EstAnomalie(x.Criticite)); // lien « Sans anomalie » du tableau de bord
        else if (!string.IsNullOrEmpty(Criticite)) q = q.Where(x => x.Criticite == Criticite);
        if (!string.IsNullOrWhiteSpace(Recherche))
        {
            var r = Recherche.Trim();
            bool C(string? v) => v?.Contains(r, StringComparison.OrdinalIgnoreCase) == true;
            q = q.Where(x => C(x.Identifiant) || C(x.NomAffiche) || C(x.Upn) || C(x.Emplacement) || C(x.Description));
        }
        var desc = Sens == "desc";
        IOrderedEnumerable<CompteUtilisateur> Par<TK>(Func<CompteUtilisateur, TK> cle, IComparer<TK>? cmp = null)
            => desc ? q.OrderByDescending(cle, cmp) : q.OrderBy(cle, cmp);
        var o = Tri switch
        {
            "domaine" => Par(x => x.Cible, StringComparer.OrdinalIgnoreCase),
            "nom" => Par(x => x.NomAffiche ?? "", StringComparer.OrdinalIgnoreCase),
            "type" => Par(x => x.Type == "" ? "~" : x.Type, StringComparer.OrdinalIgnoreCase),
            "etat" => Par(x => x.Actif ? x.Usage : "Desactive", StringComparer.OrdinalIgnoreCase),
            "connexion" => Par(x => x.DerniereConnexion ?? DateTime.MinValue),
            "motdepasse" => Par(x => x.MdpChange ?? DateTime.MinValue),
            "privilegie" => Par(x => x.Privilegie ? 1 : 0),
            "criticite" => Par(x => RangCriticite(x.Criticite)),
            "score" => Par(x => x.Score),
            _ => Par(x => x.Identifiant, StringComparer.OrdinalIgnoreCase),
        };
        q = o.ThenBy(x => x.Identifiant, StringComparer.OrdinalIgnoreCase);
        return q.ToList();
    }

    private static int RangCriticite(string c) => c switch
    {
        Criticites.Critique => 6, Criticites.Eleve => 5, Criticites.Moyen => 4, Criticites.ANettoyer => 3, Criticites.Faible => 2, Criticites.Info => 1, _ => 0,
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
        _journal.Ecrire("Export des utilisateurs", $"Format CSV : {l.Count} compte(s)");
        return File(ExportUtilisateurs.Csv(l, _t, ClassementConfigure), "text/csv; charset=utf-8", ExportUtilisateurs.NomFichier("csv", Selection));
    }

    /// <summary>Export HTML autonome et interactif (un seul fichier, CSV inclus).</summary>
    public IActionResult OnGetHtml()
    {
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        var l = Filtrer();
        var depuis = DateTime.Today.AddDays(-90);
        var mesures = _db.Mesures.Find(m => m.Jour >= depuis).ToList();
        _journal.Ecrire("Export des utilisateurs", $"Format HTML : {l.Count} compte(s)");
        var html = ExportUtilisateurs.Html(l, _t, ClassementConfigure, _db.LireParametres().NomOrganisation, DescriptionFiltres(), Selection.OrderBy(x => x).ToList(), mesures);
        return File(System.Text.Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", ExportUtilisateurs.NomFichier("html", Selection));
    }

    private string DescriptionFiltres()
    {
        var f = new List<string>();
        if (Type is "privilegies" or "standard") f.Add(_t[Type == "privilegies" ? "Comptes à privilèges" : "Comptes standard"]);
        if (Categorie == "aucun" || ClassementComptes.Types.Contains(Categorie)) f.Add(_t[ClassementComptes.Libelle(Categorie == "aucun" ? "" : Categorie!)]);
        if (Etat is not null) f.Add(_t[Etat switch { "actifs" => "Actif", "inactifs" => "Inactif", "obsoletes" => "Obsolète", "jamais" => "Jamais utilisé", "secours" => "Compte de secours", "dormants" => "Dormants", "desactives" => "Désactivé", _ => "Tous" }]);
        if (Masquer) f.Add(_t["désactivés masqués"]);
        if (MotDePasse is "sansexpiration" or "ancien" or "spn")
            f.Add(_t[MotDePasse switch { "sansexpiration" => "Mot de passe sans expiration", "ancien" => "Mot de passe de plus d'un an", _ => "SPN déclaré" }]);
        if (!string.IsNullOrEmpty(Criticite)) f.Add(_t[Criticite == "sans" ? "Sans anomalie" : Criticite]);
        if (!string.IsNullOrWhiteSpace(Recherche)) f.Add("« " + Recherche + " »");
        return f.Count == 0 ? _t["sans filtre"] : _t.F("filtres : {0}", string.Join(", ", f));
    }

    /// <summary>Lien conservant tous les filtres (pages, tri, export).</summary>
    public string Lien(int page = 1, string? tri = null, string? sens = null, string? handler = null)
    {
        var qs = new List<KeyValuePair<string, string?>> { new("f", "true") };
        qs.AddRange(Selection.Select(x => new KeyValuePair<string, string?>("c", x)));
        void Aj(string k, string? v) { if (!string.IsNullOrEmpty(v)) qs.Add(new(k, v)); }
        Aj("Type", Type); Aj("Categorie", Categorie); Aj("Etat", Etat); if (Masquer) Aj("Masquer", "true"); Aj("MotDePasse", MotDePasse); Aj("Criticite", Criticite); Aj("Recherche", Recherche);
        if (ParPage != 100) Aj("n", ParPage.ToString());
        Aj("Tri", tri ?? Tri); Aj("Sens", sens ?? Sens);
        if (page > 1) Aj("p", page.ToString());
        if (handler is not null) Aj("handler", handler);
        return Url.Page("/Utilisateurs")! + Microsoft.AspNetCore.Http.QueryString.Create(qs);
    }

    public string LienTri(string colonne)
    {
        var premier = colonne is "connexion" or "score" or "criticite" or "privilegie" ? "desc" : "asc";
        var sens = Tri == colonne ? (Sens == "asc" ? "desc" : "asc") : premier;
        return Lien(1, colonne, sens);
    }

    public string Fleche(string colonne) => Tri != colonne ? "" : Sens == "desc" ? " ▼" : " ▲";
}
