using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

/// <summary>Anomalies Microsoft Entra ID : comptes du dernier audit du locataire (meme ergonomie que la page Utilisateurs).</summary>
public class EntraIDModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Traducteur _t;
    private readonly Journal _journal;
    public EntraIDModel(BaseDonnees db, Traducteur t, Journal journal) { _db = db; _t = t; _journal = journal; }

    /// <summary>Type : membres, invites, admins.</summary>
    [BindProperty(SupportsGet = true)] public string? Type { get; set; }
    [BindProperty(SupportsGet = true)] public string? Etat { get; set; }
    [BindProperty(SupportsGet = true)] public string? Mfa { get; set; }
    /// <summary>Criticites cochees ; vide = anomalies seulement (CRITIQUE a A_NETTOYER), « toutes » = tous les comptes.</summary>
    [BindProperty(SupportsGet = true, Name = "k")] public List<string> Crit { get; set; } = new();
    [BindProperty(SupportsGet = true)] public bool Tous { get; set; }
    [BindProperty(SupportsGet = true)] public string? Recherche { get; set; }
    [BindProperty(SupportsGet = true)] public string? Tri { get; set; }
    [BindProperty(SupportsGet = true)] public string? Sens { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNo { get; set; } = 1;
    [BindProperty(SupportsGet = true, Name = "n")] public int ParPage { get; set; } = 100;
    [BindProperty(SupportsGet = true)] public string Pas { get; set; } = "jour";

    public static readonly int[] TaillesPage = { 50, 100, 250, 500, 1000, 0 };
    public const int Plafond = 10000;
    public int Taille => ParPage == 0 ? Plafond : ParPage;
    public static readonly string[] Tris = { "upn", "nom", "type", "etat", "connexion", "mfa", "roles", "licences", "criticite", "score" };
    public static readonly string[] CriticitesAnomalie = { Criticites.Critique, Criticites.Eleve, Criticites.Moyen, Criticites.ANettoyer };
    public static readonly string[] ToutesCriticites = { Criticites.Critique, Criticites.Eleve, Criticites.Moyen, Criticites.ANettoyer, Criticites.Faible, Criticites.Info };

    public HashSet<string> CritChoisies { get; private set; } = new();
    public List<CompteEntra> Lignes { get; private set; } = new();
    public List<Anomalie> AnomaliesLocataire { get; private set; } = new();
    public int Total { get; private set; }
    public int Pages { get; private set; }
    public string Locataire { get; private set; } = "";
    public DateTime? CollecteLe { get; private set; }
    public Parametres P { get; private set; } = new();
    public Courbes.Graphique? Courbe { get; private set; }
    public bool Admin => User.HasClaim(RolesPlateforme.Claim, RolesPlateforme.Administrateur);
    public (int Total, int Actifs, int Admins, int Invites, int SansMfa, int Dormants, int Ressources, int RessourcesOuvertes, Dictionary<string, int> ParCriticite) Resume { get; private set; }

    public static bool Dormant(CompteEntra x) => x.Actif && !CollecteEntra.EstRessource(x) && x.Usage is "Inactif" or "Obsolete" or "Jamais utilise";

    private List<CompteEntra> Filtrer()
    {
        P = _db.LireParametres();
        var tous = _db.ComptesEntra.FindAll().ToList();
        Locataire = tous.Select(x => x.Cible).FirstOrDefault() ?? P.AuditEntraNom;
        CollecteLe = tous.Count > 0 ? tous.Max(x => x.CollecteLe) : null;
        var parCrit = ToutesCriticites.ToDictionary(c => c, c => tous.Count(x => x.Criticite == c));
        Resume = (tous.Count, tous.Count(x => x.Actif), tous.Count(x => x.Actif && x.Privilegie), tous.Count(x => x.Actif && x.Invite),
            tous.Count(x => x.Actif && x.MfaEnregistre == false && !CollecteEntra.EstRessource(x)), tous.Count(Dormant),
            tous.Count(CollecteEntra.EstRessource), tous.Count(x => x.Actif && CollecteEntra.EstRessource(x)), parCrit);
        AnomaliesLocataire = _db.Anomalies.Find(a => a.Categorie == Categories.EntraID && a.Objet == "(locataire)").ToList();

        if (!Tris.Contains(Tri)) Tri = "criticite";
        if (Sens is not ("asc" or "desc")) Sens = Tri is "criticite" or "score" or "connexion" ? "desc" : "asc";
        CritChoisies = Tous ? new(ToutesCriticites) : new(Crit.Where(ToutesCriticites.Contains));
        if (CritChoisies.Count == 0) CritChoisies = new(CriticitesAnomalie);

        IEnumerable<CompteEntra> q = tous.Where(x => CritChoisies.Contains(x.Criticite));
        q = Type switch
        {
            "membres" => q.Where(x => !x.Invite),
            "utilisateurs" => q.Where(x => !x.Invite && !CollecteEntra.EstRessource(x)),
            "partagees" => q.Where(x => x.TypeBoite == "shared"),
            "salles" => q.Where(x => x.TypeBoite is "room" or "equipment"),
            "invites" => q.Where(x => x.Invite),
            "admins" => q.Where(x => x.Privilegie),
            "synchronises" => q.Where(x => x.Synchronise),
            "cloud" => q.Where(x => !x.Synchronise && !x.Invite),
            _ => q,
        };
        q = Etat switch
        {
            "actifs" => q.Where(x => x.Actif && x.Usage == "Actif"),
            "dormants" => q.Where(Dormant),
            "jamais" => q.Where(x => x.Actif && x.Usage == "Jamais utilise"),
            "desactives" => q.Where(x => !x.Actif),
            "ouvertes" => q.Where(x => x.Actif && CollecteEntra.EstRessource(x)),
            "urgence" => q.Where(x => x.Urgence),
            _ => q,
        };
        q = Mfa switch
        {
            "sans" => q.Where(x => x.MfaEnregistre == false && !CollecteEntra.EstRessource(x)),
            "faible" => q.Where(x => x.MfaEnregistre == true && LibelleMfa(x) == "Faible"),
            "fort" => q.Where(x => x.MfaEnregistre == true && LibelleMfa(x) != "Faible"),
            _ => q,
        };
        if (!string.IsNullOrWhiteSpace(Recherche))
        {
            var r = Recherche.Trim();
            bool C(string? v) => v?.Contains(r, StringComparison.OrdinalIgnoreCase) == true;
            q = q.Where(x => C(x.Upn) || C(x.NomAffiche) || C(x.IdentifiantAD) || x.Roles.Any(C) || x.Licences.Any(C));
        }
        var desc = Sens == "desc";
        IOrderedEnumerable<CompteEntra> Par<TK>(Func<CompteEntra, TK> cle, IComparer<TK>? cmp = null) => desc ? q.OrderByDescending(cle, cmp) : q.OrderBy(cle, cmp);
        var o = Tri switch
        {
            "nom" => Par(x => x.NomAffiche ?? "", StringComparer.OrdinalIgnoreCase),
            "type" => Par(x => TypeCompte(x), StringComparer.OrdinalIgnoreCase),
            "etat" => Par(x => LibelleEtat(x), StringComparer.OrdinalIgnoreCase),
            "connexion" => Par(x => x.DerniereConnexion ?? DateTime.MinValue),
            "mfa" => Par(x => x.MfaEnregistre is null ? -1 : x.MfaEnregistre == false ? 0 : LibelleMfa(x) == "Faible" ? 1 : 2),
            "roles" => Par(x => x.Roles.Count),
            "licences" => Par(x => x.Licences.Count),
            "criticite" => Par(x => Rang(x.Criticite)),
            "score" => Par(x => x.Score),
            _ => Par(x => x.Upn, StringComparer.OrdinalIgnoreCase),
        };
        return o.ThenByDescending(x => x.Score).ThenBy(x => x.Upn, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static int Rang(string c) => c switch
    {
        Criticites.Critique => 6, Criticites.Eleve => 5, Criticites.Moyen => 4, Criticites.ANettoyer => 3, Criticites.Faible => 2, Criticites.Info => 1, _ => 0,
    };

    /// <summary>Type lisible : invite, boite sans titulaire (partagee, salle, equipement), sinon compte utilisateur (admin, synchronise, cloud).</summary>
    public static string TypeCompte(CompteEntra x) => x.Invite ? "Invité" : x.TypeBoite switch
    {
        "shared" => "Boîte partagée", "room" => "Salle", "equipment" => "Équipement",
        _ => x.Privilegie ? "Administrateur" : x.Synchronise ? "Synchronisé" : "Cloud",
    };

    /// <summary>Etat MFA lisible : Indisponible (licence), Aucun, Faible (SMS, appel, courriel seulement), Renforcé.</summary>
    public static string LibelleMfa(CompteEntra x)
    {
        if (x.MfaEnregistre is null) return "Indisponible";
        if (x.MfaEnregistre == false) return "Aucun";
        var faibles = new[] { "mobilePhone", "alternateMobilePhone", "officePhone", "email" };
        return x.MethodesMfa.Count > 0 && x.MethodesMfa.All(m => faibles.Contains(m, StringComparer.OrdinalIgnoreCase)) ? "Faible" : "Renforcé";
    }

    /// <summary>« Connexion bloquée » = accountEnabled false (bouton « Bloquer la connexion » du centre d'administration).</summary>
    public static string LibelleEtat(CompteEntra x) => !x.Actif ? "Connexion bloquée" : CollecteEntra.EstRessource(x) ? "Connexion autorisée" : x.Usage switch
    {
        "Inconnu" => "Inconnu (licence)", "Urgence" => "Compte d'urgence", _ => ExportUtilisateurs.Usage(x.Usage),
    };

    /// <summary>Classe CSS de l'etat (pastille a point colore, distincte des badges de criticite).</summary>
    public static string ClasseEtat(CompteEntra x) => !x.Actif ? "bloque" : CollecteEntra.EstRessource(x) ? "ouverte" : x.Usage switch
    {
        "Actif" => "actif", "Inactif" => "inactif", "Obsolete" => "obsolete", "Jamais utilise" => "jamais", "Urgence" => "urgence", _ => "inconnu",
    };

    public void OnGet()
    {
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        if (!Courbes.Pas.Contains(Pas)) Pas = "jour";
        var l = Filtrer();
        Total = l.Count;
        if (!TaillesPage.Contains(ParPage)) ParPage = 100;
        Pages = Math.Max(1, (Total + Taille - 1) / Taille);
        PageNo = Math.Clamp(PageNo, 1, Pages);
        Lignes = l.Skip((PageNo - 1) * Taille).Take(Taille).ToList();
        if (Locataire != "")
        {
            var depuis = DateTime.Today.AddDays(-365);
            var mesures = _db.Mesures.Find(m => m.Categorie == Categories.EntraID && m.Jour >= depuis).ToList();
            var g = Courbes.Une(mesures, Locataire, "Locataire", new[] { Categories.EntraID }, Pas);
            Courbe = g.Dates.Count > 1 ? g : null;
        }
    }

    /// <summary>Export HTML autonome et interactif (CSV inclus) : contient des noms et des roles, reserve aux administrateurs et journalise.</summary>
    public IActionResult OnGetHtml()
    {
        if (!Admin) return Forbid();
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        var l = Filtrer();
        var mesures = _db.Mesures.Find(m => m.Categorie == Categories.EntraID && m.Jour >= DateTime.Today.AddDays(-90)).ToList();
        var html = ExportEntra.Html(l, AnomaliesLocataire, _t, P, Locataire, mesures);
        _journal.Ecrire("Export Entra ID", $"{l.Count} compte(s), {Locataire}");
        return File(System.Text.Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", ExportEntra.NomFichier("html"));
    }

    public IActionResult OnGetCsv()
    {
        if (!Admin) return Forbid();
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        var l = Filtrer();
        _journal.Ecrire("Export Entra ID (CSV)", $"{l.Count} compte(s), {Locataire}");
        return File(ExportEntra.Csv(l, _t), "text/csv; charset=utf-8", ExportEntra.NomFichier("csv"));
    }

    public string Lien(int page = 1, string? tri = null, string? sens = null, string? handler = null)
    {
        var qs = new List<KeyValuePair<string, string?>>();
        void Aj(string k, string? v) { if (!string.IsNullOrEmpty(v)) qs.Add(new(k, v)); }
        if (Tous) Aj("Tous", "true"); else qs.AddRange(CritChoisies.Select(c => new KeyValuePair<string, string?>("k", c)));
        Aj("Type", Type); Aj("Etat", Etat); Aj("Mfa", Mfa); Aj("Recherche", Recherche);
        if (Pas != "jour") Aj("Pas", Pas);
        if (ParPage != 100) Aj("n", ParPage.ToString());
        Aj("Tri", tri ?? Tri); Aj("Sens", sens ?? Sens);
        if (page > 1) Aj("p", page.ToString());
        if (handler is not null) Aj("handler", handler);
        return Url.Page("/EntraID")! + Microsoft.AspNetCore.Http.QueryString.Create(qs);
    }

    public string LienTri(string colonne)
    {
        var premier = colonne is "connexion" or "score" or "criticite" or "roles" ? "desc" : "asc";
        return Lien(1, colonne, Tri == colonne ? (Sens == "asc" ? "desc" : "asc") : premier);
    }

    public string Fleche(string colonne) => Tri != colonne ? "" : Sens == "desc" ? " ▼" : " ▲";
}
