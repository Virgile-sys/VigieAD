using AuditPlateforme.Web.Data;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

public class AnomaliesModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Services.Traducteur _t;
    private readonly Services.Journal _journal;
    public AnomaliesModel(BaseDonnees db, Services.Traducteur t, Services.Journal journal) { _db = db; _t = t; _journal = journal; }

    // Anciens liens (tableau de bord, mails) : une cible et une categorie.
    [BindProperty(SupportsGet = true)] public string? Cle { get; set; }
    [BindProperty(SupportsGet = true)] public string? Cible { get; set; }
    [BindProperty(SupportsGet = true)] public string? Categorie { get; set; }
    /// <summary>Cibles cochees ; sans le marqueur f, toutes (ou celle de l'ancien lien).</summary>
    [BindProperty(SupportsGet = true, Name = "c")] public List<string> Choix { get; set; } = new();
    [BindProperty(SupportsGet = true, Name = "f")] public bool Filtre { get; set; }
    [BindProperty(SupportsGet = true)] public string? Criticite { get; set; }
    [BindProperty(SupportsGet = true)] public string? Recherche { get; set; }
    [BindProperty(SupportsGet = true)] public string? Tri { get; set; }
    [BindProperty(SupportsGet = true)] public string? Sens { get; set; }

    public static readonly string[] Tris = { "criticite", "score", "objet", "cible", "categorie", "connexion", "raisons", "type" };
    public List<string> Cibles { get; private set; } = new();
    public List<string> CategoriesDisponibles { get; private set; } = new();
    public HashSet<string> Selection { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<Anomalie> Lignes { get; private set; } = new();
    public int Total { get; private set; }
    /// <summary>Derniere connexion des comptes et ordinateurs (inventaire du dernier audit), par « cible|objet ».</summary>
    public Dictionary<string, DateTime?> Connexions { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public bool AvecConnexion { get; private set; }
    /// <summary>Type de l'objet (Serveur, Poste, Administrateur, Service, Utilisateur ; "" = compte non classe), par « categorie|cible|objet ».</summary>
    public Dictionary<string, string> TypesObjets { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public bool AvecType { get; private set; }
    public string? TypeObjet(Anomalie a) => TypesObjets.TryGetValue(CleObjet(a), out var t) ? t : null;
    /// <summary>Libelle affiche du type (null = sans objet, ex. permissions NTFS).</summary>
    public static string? LibelleType(string? t) => t switch
    {
        null => null, "Serveur" => "Serveur", "Poste" => "Ordinateur", _ => Services.ClassementComptes.Libelle(t),
    };
    public static string CleObjet(Anomalie a) => a.Categorie + "|" + a.Cible + "|" + a.Objet;
    public bool Connue(Anomalie a) => Connexions.ContainsKey(CleObjet(a));
    public DateTime? Connexion(Anomalie a) => Connexions.TryGetValue(CleObjet(a), out var d) ? d : null;
    public DateTime? MesureLe { get; private set; }
    public const int Max = 2000;

    private static int Rang(string criticite) => criticite switch
    {
        Criticites.Critique => 4, Criticites.Eleve => 3, Criticites.Moyen => 2, Criticites.ANettoyer => 1, _ => 0,
    };

    public void OnGet() => Lignes = Charger().Take(Max).ToList();

    /// <summary>Export CSV de toute la selection (filtres et tri de la page, sans la limite d'affichage). Jamais joint aux mails.</summary>
    public IActionResult OnGetCsv()
    {
        var tout = Charger();
        _journal.Ecrire("Export des anomalies", $"Format CSV : {tout.Count} anomalie(s)");
        return File(Services.ExportAnomalies.Csv(tout, a => (Connue(a), Connexion(a)), a => LibelleType(TypeObjet(a)), _t), "text/csv; charset=utf-8", Services.ExportAnomalies.NomFichier(Selection));
    }

    /// <summary>Categories dont le detail est reserve aux administrateurs (les Lecteurs n'en voient que les compteurs).</summary>
    public static bool ReserveAdmin(string categorie) => categorie is Categories.Permissions or Categories.EntraID;

    private List<Anomalie> Charger()
    {
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        // Detail NTFS (carte des acces) et comptes Entra ID (MFA, roles) : administrateurs uniquement.
        var admin = User.HasClaim(Services.RolesPlateforme.Claim, Services.RolesPlateforme.Administrateur);
        var mesures = _db.Mesures.FindAll().Select(m => (m.Cible, m.Categorie)).Distinct()
            .Where(m => admin || !ReserveAdmin(m.Categorie)).ToList();
        Cibles = mesures.Select(m => m.Cible).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
        CategoriesDisponibles = mesures.Select(m => m.Categorie).Distinct().OrderBy(x => x).ToList();
        if (Cle?.Split('|') is [var ci, var ca]) { Cible = ci; Categorie = ca; }

        IEnumerable<string> choisies = Filtre ? Choix : Cible is not null ? new[] { Cible } : Cibles;
        Selection = new HashSet<string>(choisies.Where(x => Cibles.Contains(x, StringComparer.OrdinalIgnoreCase)), StringComparer.OrdinalIgnoreCase);
        if (Categorie is not null && !CategoriesDisponibles.Contains(Categorie)) Categorie = null;
        if (Criticite is not null && Rang(Criticite) == 0) Criticite = null;
        if (!Tris.Contains(Tri)) Tri = "criticite";
        var desc = Sens != "asc";
        Sens = desc ? "desc" : "asc";
        if (Selection.Count == 0) return new();

        var cibles = Selection.ToList(); var cat = Categorie;
        var q = _db.Anomalies.Find(a => cibles.Contains(a.Cible)).AsEnumerable();
        if (cat is not null) q = q.Where(a => a.Categorie == cat);
        if (!admin) q = q.Where(a => !ReserveAdmin(a.Categorie));
        if (Criticite is not null) q = q.Where(a => a.Criticite == Criticite);
        var classement = new Services.ClassementComptes(_db.LireParametres());
        foreach (var u in _db.Utilisateurs.Find(x => cibles.Contains(x.Cible)))
        {
            var k = Categories.Utilisateurs + "|" + u.Cible + "|" + u.Identifiant;
            Connexions[k] = u.DerniereConnexion;
            TypesObjets[k] = classement.Type(u.Emplacement);
        }
        foreach (var p in _db.Postes.Find(x => cibles.Contains(x.Cible)))
        {
            var k = Categories.Ordinateurs + "|" + p.Cible + "|" + p.Nom;
            Connexions[k] = p.DerniereConnexion;
            TypesObjets[k] = p.Serveur ? "Serveur" : "Poste";
        }
        AvecType = cat != Categories.Permissions && TypesObjets.Count > 0;
        AvecConnexion = cat != Categories.Permissions && Connexions.Count > 0;
        if (!string.IsNullOrWhiteSpace(Recherche))
        {
            var r = Recherche.Trim();
            q = q.Where(a => a.Objet.Contains(r, StringComparison.OrdinalIgnoreCase) || a.Raisons.Contains(r, StringComparison.OrdinalIgnoreCase));
        }
        // Tri principal choisi, puis score et objet pour un ordre stable.
        IOrderedEnumerable<Anomalie> o = Tri switch
        {
            "score" => desc ? q.OrderByDescending(a => a.Score) : q.OrderBy(a => a.Score),
            "objet" => desc ? q.OrderByDescending(a => a.Objet, StringComparer.OrdinalIgnoreCase) : q.OrderBy(a => a.Objet, StringComparer.OrdinalIgnoreCase),
            "cible" => desc ? q.OrderByDescending(a => a.Cible) : q.OrderBy(a => a.Cible),
            "categorie" => desc ? q.OrderByDescending(a => a.Categorie) : q.OrderBy(a => a.Categorie),
            "connexion" => desc ? q.OrderByDescending(a => Connexion(a) ?? DateTime.MinValue) : q.OrderBy(a => Connexion(a) ?? DateTime.MinValue),
            "type" => desc ? q.OrderByDescending(a => LibelleType(TypeObjet(a)) ?? "") : q.OrderBy(a => LibelleType(TypeObjet(a)) ?? ""),
            "raisons" => desc ? q.OrderByDescending(a => a.Raisons) : q.OrderBy(a => a.Raisons),
            _ => desc ? q.OrderByDescending(a => Rang(a.Criticite)) : q.OrderBy(a => Rang(a.Criticite)),
        };
        var tout = o.ThenByDescending(a => a.Score).ThenBy(a => a.Objet).ToList();
        Total = tout.Count;
        MesureLe = _db.Mesures.Find(m => cibles.Contains(m.Cible)).Select(m => (DateTime?)m.MesureLe).DefaultIfEmpty(null).Max();
        return tout;
    }

    /// <summary>Lien d'en-tete de colonne : meme filtre, tri sur la colonne (second clic : sens inverse).</summary>
    public string LienTri(string colonne) => Lien(colonne, Tri == colonne && Sens == "desc" ? "asc" : "desc");

    /// <summary>Export CSV : memes filtres et meme tri que l'affichage.</summary>
    public string LienCsv() => Lien(Tri!, Sens!, "Csv");

    private string Lien(string colonne, string sens, string? handler = null)
    {
        var qs = new List<KeyValuePair<string, string?>> { new("f", "true") };
        qs.AddRange(Selection.Select(x => new KeyValuePair<string, string?>("c", x)));
        if (Categorie is not null) qs.Add(new("Categorie", Categorie));
        if (Criticite is not null) qs.Add(new("Criticite", Criticite));
        if (!string.IsNullOrWhiteSpace(Recherche)) qs.Add(new("Recherche", Recherche));
        qs.Add(new("Tri", colonne)); qs.Add(new("Sens", sens));
        if (handler is not null) qs.Add(new("handler", handler));
        return Url.Page("/Anomalies")! + Microsoft.AspNetCore.Http.QueryString.Create(qs);
    }

    public string Fleche(string colonne) => Tri != colonne ? "" : Sens == "desc" ? " ▼" : " ▲";
}
