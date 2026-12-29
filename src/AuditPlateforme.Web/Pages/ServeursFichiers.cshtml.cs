using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

/// <summary>
/// Serveurs de fichiers : cartes par serveur (anomalies, courbe, actualisation), partages, puis tableau des dossiers
/// a droits explicites. Le detail des permissions est une carte d'acces sensible : reserve aux administrateurs.
/// </summary>
public class ServeursFichiersModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Traducteur _t;
    private readonly AgentsNtfs _agents;
    private readonly MoteurAudit _moteur;
    private readonly Journal _journal;
    private readonly IHostApplicationLifetime _vie;
    public ServeursFichiersModel(BaseDonnees db, Traducteur t, AgentsNtfs agents, MoteurAudit moteur, Journal journal, IHostApplicationLifetime vie)
    { _db = db; _t = t; _agents = agents; _moteur = moteur; _journal = journal; _vie = vie; }

    /// <summary>Serveurs coches ; sans le marqueur f : tous.</summary>
    [BindProperty(SupportsGet = true, Name = "c")] public List<string> Choix { get; set; } = new();
    [BindProperty(SupportsGet = true, Name = "f")] public bool Filtre { get; set; }
    /// <summary>Partages coches (un seul serveur selectionne) ; vide = tous.</summary>
    [BindProperty(SupportsGet = true, Name = "sh")] public List<string> ChoixPartages { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? Criticite { get; set; }
    [BindProperty(SupportsGet = true)] public string? Recherche { get; set; }
    /// <summary>Tous les dossiers a droits explicites, pas seulement ceux en anomalie.</summary>
    [BindProperty(SupportsGet = true)] public bool Tous { get; set; }
    /// <summary>Seulement les dossiers avec une anomalie absente du scan precedent.</summary>
    [BindProperty(SupportsGet = true, Name = "nv")] public bool Nouveaux { get; set; }
    /// <summary>Dossier dont le detail est ouvert (lien direct).</summary>
    [BindProperty(SupportsGet = true, Name = "d")] public string? Ouvert { get; set; }
    [BindProperty(SupportsGet = true)] public string? Tri { get; set; }
    [BindProperty(SupportsGet = true)] public string? Sens { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNo { get; set; } = 1;
    [BindProperty(SupportsGet = true, Name = "n")] public int ParPage { get; set; } = 100;
    public static readonly int[] TaillesPage = { 50, 100, 250, 500, 0 };
    public const int Plafond = 5000;
    public int Taille => ParPage == 0 ? Plafond : ParPage;
    public static readonly string[] Tris = { "criticite", "chemin", "probleme", "serveur", "partage", "anomalies", "entrees" };

    public sealed record Carte(ServeurFichiers Serveur, ScanNtfs? Scan, int Critique, int Eleve, int Moyen, int Explicites, Courbes.Graphique? Courbe,
        string Mode, string Etat, string? EtatDetail, bool Retard, DateTime? DernierResultat, bool PeutActualiser, string? Blocage);

    public bool Admin => User.HasClaim(RolesPlateforme.Claim, RolesPlateforme.Administrateur);
    public List<Carte> Cartes { get; private set; } = new();
    public List<string> NomsServeurs { get; private set; } = new();
    public HashSet<string> Selection { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<PartageNtfs> Partages { get; private set; } = new();
    public HashSet<string> SelectionPartages { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<DossierNtfs> Lignes { get; private set; } = new();
    public int Total { get; private set; }
    public int Pages { get; private set; }
    public bool EnAttente { get; private set; }
    /// <summary>Nombre de dossiers par criticite (avec les autres filtres) : "" = toutes, "sans" = sans anomalie.</summary>
    public Dictionary<string, int> ParCriticite { get; private set; } = new();
    /// <summary>Nombre de dossiers par partage (avec les autres filtres).</summary>
    public Dictionary<string, int> ParPartage { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public int NbNouveaux { get; private set; }
    public DetailDossier? Detail { get; private set; }

    /// <summary>Contenu du panneau de detail d'un dossier.</summary>
    public sealed record DetailDossier(DossierNtfs Dossier, List<(AceNtfs Ace, ComptesNtfs.Vue Vue)> Entrees, ConseilsNtfs.Resultat Conseil,
        DossierNtfs? Parent, bool ParentDirect, string CheminCourt, string Lien);

    /// <summary>Probleme principal d'un dossier : l'entree la plus grave.</summary>
    public static AceNtfs? Pire(DossierNtfs d) => d.Aces.Where(a => a.Criticite == d.CriticiteMax && a.Libelle.Length > 0).FirstOrDefault();

    /// <summary>Chemin a partir du partage (le debut \\serveur\ est retire).</summary>
    public static string CheminCourt(DossierNtfs d)
    {
        var prefixe = @"\\" + d.Serveur + @"\";
        return d.Chemin.StartsWith(prefixe, StringComparison.OrdinalIgnoreCase) ? d.Chemin[prefixe.Length..] : d.Chemin;
    }

    private static int Rang(string c) => c switch { Criticites.Critique => 3, Criticites.Eleve => 2, Criticites.Moyen => 1, _ => 0 };

    private void ChargerCartes()
    {
        var serveurs = _db.Serveurs.FindAll().OrderBy(s => s.Nom).ToList();
        var p = _db.LireParametres();
        foreach (var s in serveurs.Where(AgentsNtfs.Echeances).ToList()) _db.Serveurs.Update(s);
        var noms = serveurs.Select(s => s.Nom).ToList();
        var depuis = DateTime.Today.AddDays(-90);
        var mesures = _db.Mesures.Find(m => m.Jour >= depuis && m.Categorie == Categories.Permissions).ToList();
        var courbes = Courbes.Construire(mesures, Array.Empty<DomaineAD>(), serveurs, "jour").ToDictionary(g => g.Cible, StringComparer.OrdinalIgnoreCase);
        var anomalies = _db.Anomalies.Find(a => a.Categorie == Categories.Permissions).GroupBy(a => a.Cible, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => (C: g.Count(a => a.Criticite == Criticites.Critique), E: g.Count(a => a.Criticite == Criticites.Eleve), M: g.Count(a => a.Criticite == Criticites.Moyen)), StringComparer.OrdinalIgnoreCase);
        var dernieres = _db.Mesures.Find(m => m.Categorie == Categories.Permissions).GroupBy(m => m.Cible, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.OrderBy(m => m.Jour).Last(), StringComparer.OrdinalIgnoreCase);
        foreach (var s in serveurs)
        {
            var scan = _db.ScansNtfs.FindById(s.Nom);
            var explicites = scan?.DossiersDetailles ?? 0;
            anomalies.TryGetValue(s.Nom, out var a);
            // Anomalies au-dela du detail : la mesure du jour fait foi.
            if (dernieres.TryGetValue(s.Nom, out var m) && m.Anomalies > a.C + a.E + a.M) a = (m.Critique, m.Eleve, m.Moyen);
            var mode = s.AgentActif ? (s.AgentVersion is null ? "Agent v1 : à réinstaller" : s.AgentVersion == "" ? "Agent local (premier contact attendu)" : "Agent local") : s.CompteServiceId is not null ? "Lecture à distance" : "Agent non installé";
            var dernier = scan?.Le ?? s.AgentDerniereRemontee;
            var retard = s.Actif && (s.AgentActif || s.CompteServiceId is not null) && (dernier is null || DateTime.UtcNow - dernier > TimeSpan.FromDays(2));
            var (etat, detail) = Etat(s);
            string? blocage = null;
            if (!s.Actif) blocage = "Serveur inactif.";
            else if (s.AgentActif && s.AgentVersion is null) blocage = "Agent v1 : réinstallez l'agent pour activer l'actualisation à la demande.";
            else if (!s.AgentActif && s.CompteServiceId is null) blocage = "Installez d'abord l'agent (bouton « Installer l'agent ou supprimer », ou Configuration > Serveurs NTFS).";
            else if (s.ScanEtat is EtatsScan.Demande or EtatsScan.EnCours) blocage = "Actualisation en cours.";
            else if (s.AgentActif && s.ScanDebutLe is { } debut && DateTime.UtcNow - debut < AgentsNtfs.EcartDemandes)
                blocage = _t.F("Nouvelle actualisation possible à {0} (au plus une toutes les 30 minutes).", (debut + AgentsNtfs.EcartDemandes).ToLocalTime().ToString("HH:mm"));
            if (s.ScanEtat is EtatsScan.Demande or EtatsScan.EnCours) EnAttente = true;
            Cartes.Add(new Carte(s, scan, a.C, a.E, a.M, explicites, courbes.GetValueOrDefault(s.Nom), mode, etat, detail, retard, dernier, blocage is null, blocage));
        }
        NomsServeurs = noms;
        IEnumerable<string> choisis = Filtre ? Choix : noms;
        Selection = new HashSet<string>(choisis.Where(x => noms.Contains(x, StringComparer.OrdinalIgnoreCase)), StringComparer.OrdinalIgnoreCase);
        if (Selection.Count == 1 && _db.ScansNtfs.FindById(Selection.First()) is { } sc) Partages = sc.Partages.OrderBy(x => x.Nom, StringComparer.OrdinalIgnoreCase).ToList();
        SelectionPartages = new HashSet<string>(ChoixPartages.Where(x => Partages.Any(p => p.Nom.Equals(x, StringComparison.OrdinalIgnoreCase))), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Etat de l'actualisation, en clair : « Demandé », « Scan en cours depuis... », « Terminé ».</summary>
    private (string, string?) Etat(ServeurFichiers s) => s.ScanEtat switch
    {
        EtatsScan.Demande => (_t["Demandé, prise en charge en moins de 5 minutes"], s.ScanDemandeLe is { } d ? _t.F("demandé à {0}", d.ToLocalTime().ToString("HH:mm")) : null),
        EtatsScan.EnCours => (_t.F("Scan en cours depuis {0}", (s.ScanDebutLe ?? DateTime.UtcNow).ToLocalTime().ToString("HH:mm")), null),
        EtatsScan.Termine => (_t.F("Terminé à {0}", (s.ScanFinLe ?? DateTime.UtcNow).ToLocalTime().ToString("dd/MM HH:mm")), _t.Libre(s.ScanMessage)),
        EtatsScan.Echec => (_t["Échec du dernier scan"], _t.Libre(s.ScanMessage)),
        _ => ("", null),
    };

    private List<DossierNtfs> Filtrer()
    {
        if (!Tris.Contains(Tri)) Tri = "criticite";
        if (Sens != "asc" && Sens != "desc") Sens = Tri is "criticite" or "anomalies" or "entrees" ? "desc" : "asc";
        if (Recherche?.Length > 100) Recherche = Recherche[..100];
        if (Selection.Count == 0) return new();
        var noms = Selection.ToList();
        if (Criticite == "sans") Tous = true;
        var connus = Comptes();
        IEnumerable<DossierNtfs> b = _db.Dossiers.Find(d => noms.Contains(d.Serveur)).ToList();
        if (!Tous) b = b.Where(d => d.Anomalies > 0);
        if (!string.IsNullOrWhiteSpace(Recherche))
        {
            var r = Recherche.Trim();
            // Recherche aussi dans les noms retrouves par VigieAD (SID non resolus par le serveur).
            b = b.Where(d => d.Chemin.Contains(r, StringComparison.OrdinalIgnoreCase) || d.Aces.Any(a => a.Compte.Contains(r, StringComparison.OrdinalIgnoreCase)
                || (connus.TryGetValue(a.Compte.ToLowerInvariant(), out var c) && c.Nom.Contains(r, StringComparison.OrdinalIgnoreCase))));
        }
        var base0 = b.ToList();
        NbNouveaux = base0.Count(d => d.Nouvelles > 0);
        if (Nouveaux) base0 = base0.Where(d => d.Nouvelles > 0).ToList();
        bool Crit(DossierNtfs d, string? c) => c switch
        {
            Criticites.Critique or Criticites.Eleve or Criticites.Moyen => d.CriticiteMax == c,
            "sans" => d.Anomalies == 0,
            _ => true,
        };
        var dansPartages = base0.Where(d => SelectionPartages.Count == 0 || SelectionPartages.Contains(d.Partage)).ToList();
        ParCriticite[""] = dansPartages.Count;
        foreach (var c in new[] { Criticites.Critique, Criticites.Eleve, Criticites.Moyen, "sans" }) ParCriticite[c] = dansPartages.Count(d => Crit(d, c));
        ParPartage = base0.Where(d => Crit(d, Criticite)).GroupBy(d => d.Partage, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        IEnumerable<DossierNtfs> q = dansPartages.Where(d => Crit(d, Criticite));
        var desc = Sens == "desc";
        IOrderedEnumerable<DossierNtfs> Par<TK>(Func<DossierNtfs, TK> cle, IComparer<TK>? cmp = null) => desc ? q.OrderByDescending(cle, cmp) : q.OrderBy(cle, cmp);
        var o = Tri switch
        {
            "chemin" => Par(d => d.Chemin, StringComparer.OrdinalIgnoreCase),
            "probleme" => Par(d => Pire(d)?.Libelle is { Length: > 0 } l ? l : "\uffff", StringComparer.CurrentCultureIgnoreCase),
            "serveur" => Par(d => d.Serveur, StringComparer.OrdinalIgnoreCase),
            "partage" => Par(d => d.Partage, StringComparer.OrdinalIgnoreCase),
            "anomalies" => Par(d => d.Anomalies),
            "entrees" => Par(d => d.Aces.Count),
            _ => Par(d => Rang(d.CriticiteMax) * 1000 + Math.Min(d.Anomalies, 999)),
        };
        return o.ThenBy(d => d.Chemin, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public void OnGet()
    {
        ChargerCartes();
        if (!Admin) return;
        var l = Filtrer();
        Total = l.Count;
        if (!TaillesPage.Contains(ParPage)) ParPage = 100;
        Pages = Math.Max(1, (Total + Taille - 1) / Taille);
        PageNo = Math.Clamp(PageNo, 1, Pages);
        Lignes = l.Skip((PageNo - 1) * Taille).Take(Taille).ToList();
        if (Ids.Lire(Ouvert) is { } oid && _db.Dossiers.FindById(oid) is { } d && Selection.Contains(d.Serveur)) Detail = Construire(d);
        else Ouvert = null;
    }

    private Dictionary<string, CompteNtfs>? _comptes;
    /// <summary>Comptes des droits NTFS relus dans les domaines audites (cle : compte releve, en minuscules).</summary>
    private Dictionary<string, CompteNtfs> Comptes() => _comptes ??= _db.ComptesNtfs.FindAll().GroupBy(c => c.Id).ToDictionary(g => g.Key, g => g.First());

    private DetailDossier Construire(DossierNtfs d)
    {
        var connus = Comptes();
        var domaines = _db.Domaines.FindAll().ToList();
        var entrees = d.Aces.Select(a => (a, ComptesNtfs.Decrire(a.Compte, connus, domaines))).ToList();
        // Dossier d'ou viennent les droits herites : l'ancetre le plus proche qui a des droits explicites.
        DossierNtfs? parent = null; var direct = false;
        var nom = d.Serveur;
        var ancetres = _db.Dossiers.Find(x => x.Serveur == nom).Where(x => x.Id != d.Id && d.Chemin.StartsWith(x.Chemin.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)).ToList();
        if (ancetres.Count > 0)
        {
            parent = ancetres.OrderByDescending(x => x.Chemin.Length).First();
            var reste = d.Chemin[(parent.Chemin.TrimEnd('\\').Length + 1)..];
            direct = !reste.Contains('\\');
        }
        var conseil = ConseilsNtfs.Construire(d, EnregistrementNtfs.CheminLocal(d, _db.ScansNtfs.FindById(nom)),
            c => ComptesNtfs.Decrire(c, connus, domaines), _t.Libre);
        return new DetailDossier(d, entrees, conseil, parent, direct, CheminCourt(d), LienDossier(d.Id.ToString()));
    }

    /// <summary>Panneau de detail d'un dossier (charge a la demande par la page) : administrateurs uniquement.</summary>
    public IActionResult OnGetDetail(string id)
    {
        if (!Admin) return Forbid();
        if (Ids.Lire(id) is not { } oid || _db.Dossiers.FindById(oid) is not { } d) return NotFound();
        ChargerCartes();
        return Partial("_DetailDossierNtfs", Construire(d));
    }

    /// <summary>Lien vers la page avec les filtres actuels et le detail de ce dossier ouvert.</summary>
    public string LienDossier(string id)
    {
        var l = Lien(PageNo);
        var i = l.IndexOf('#');
        var sans = i >= 0 ? l[..i] : l;
        return sans + (sans.Contains('?') ? "&" : "?") + "d=" + Uri.EscapeDataString(id);
    }

    private string Auteur => User.FindFirst("name")?.Value ?? User.Identity?.Name ?? "?";

    /// <summary>Actualisation a la demande : agent (sondage toutes les 5 minutes) ou lecture a distance immediate.</summary>
    public IActionResult OnPostActualiser(string id)
    {
        if (!Admin) return Forbid();
        if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } s) return NotFound();
        if (!s.Actif) TempData["Erreur"] = _t["Serveur inactif."];
        else if (s.AgentActif)
        {
            var r = _agents.Demander(s, Auteur);
            TempData[r.Acceptee ? "Succes" : "Erreur"] = $"{s.Nom} : {_t.Libre(r.Message)}";
            if (r.Acceptee) _journal.Ecrire("Actualisation demandée", s.Nom);
        }
        else if (s.CompteServiceId is not null)
        {
            if (s.ScanDebutLe is { } debut && DateTime.UtcNow - debut < TimeSpan.FromMinutes(5)) TempData["Erreur"] = _t["Un scan vient d'avoir lieu : réessayez dans quelques minutes."];
            else if (_moteur.DemarrerServeur(s, Auteur, _vie.ApplicationStopping)) { TempData["Succes"] = _t.F("{0} : actualisation lancée.", s.Nom); _journal.Ecrire("Actualisation demandée", s.Nom); }
            else TempData["Erreur"] = _t["Un audit est déjà en cours : réessayez à la fin."];
        }
        else TempData["Erreur"] = _t["Installez d'abord l'agent (bouton « Installer l'agent ou supprimer », ou Configuration > Serveurs NTFS)."];
        return RedirectToPage(new { f = Filtre ? "true" : null, c = Filtre ? Choix : null });
    }

    /// <summary>Rapport HTML autonome et interactif (carte des permissions) : administrateurs uniquement, telechargement journalise.</summary>
    public IActionResult OnGetRapport(string? serveur)
    {
        if (!Admin) return Forbid();
        ChargerCartes();
        // Liste deroulante du haut de page : un serveur, ou vide = tous les serveurs deja scannes.
        var noms = (serveur is null && Filtre ? Selection.ToList()
            : Cartes.Where(c => c.Scan is not null && (string.IsNullOrEmpty(serveur) || c.Serveur.Nom.Equals(serveur, StringComparison.OrdinalIgnoreCase))).Select(c => c.Serveur.Nom).ToList())
            .OrderBy(x => x).ToList();
        if (noms.Count == 0) return RedirectToPage();
        var html = ExportNtfs.Html(_db, noms, _t, _db.LireParametres().NomOrganisation);
        _journal.Ecrire("Rapport des serveurs de fichiers téléchargé", string.Join(", ", noms));
        return File(System.Text.Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", ExportNtfs.NomFichier(noms));
    }

    /// <summary>Lien conservant tous les filtres (pages, tri, rapport).</summary>
    public string Lien(int page = 1, string? tri = null, string? sens = null, string? handler = null, IEnumerable<string>? serveurs = null, IEnumerable<string>? partages = null, string? criticite = null)
    {
        var qs = new List<KeyValuePair<string, string?>> { new("f", "true") };
        qs.AddRange((serveurs ?? Selection).Select(x => new KeyValuePair<string, string?>("c", x)));
        qs.AddRange((partages ?? SelectionPartages).Select(x => new KeyValuePair<string, string?>("sh", x)));
        void Aj(string k, string? v) { if (!string.IsNullOrEmpty(v)) qs.Add(new(k, v)); }
        Aj("Criticite", criticite ?? Criticite); Aj("Recherche", Recherche); if (Tous) Aj("Tous", "true"); if (Nouveaux) Aj("nv", "true");
        if (ParPage != 100) Aj("n", ParPage.ToString());
        Aj("Tri", tri ?? Tri); Aj("Sens", sens ?? Sens);
        if (page > 1) Aj("p", page.ToString());
        if (handler is not null) Aj("handler", handler);
        return Url.Page("/ServeursFichiers")! + Microsoft.AspNetCore.Http.QueryString.Create(qs) + (handler is null ? "#tableau-ntfs" : "");
    }

    public string LienTri(string colonne)
    {
        var premier = colonne is "criticite" or "anomalies" or "entrees" ? "desc" : "asc";
        var sens = Tri == colonne ? (Sens == "asc" ? "desc" : "asc") : premier;
        return Lien(1, colonne, sens);
    }

    public string Fleche(string colonne) => Tri != colonne ? "" : Sens == "desc" ? " ▼" : " ▲";
}
