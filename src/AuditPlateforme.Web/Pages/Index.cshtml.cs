using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

public class IndexModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly MoteurAudit _moteur;
    public IndexModel(BaseDonnees db, MoteurAudit moteur) { _db = db; _moteur = moteur; }

    [BindProperty(SupportsGet = true)] public int Periode { get; set; } = 90;
    [BindProperty(SupportsGet = true)] public string Pas { get; set; } = "jour";
    /// <summary>Cibles cochees (domaines et serveurs). Sans le marqueur f, tout est selectionne.</summary>
    [BindProperty(SupportsGet = true, Name = "c")] public List<string> Choix { get; set; } = new();
    [BindProperty(SupportsGet = true, Name = "f")] public bool Filtre { get; set; }

    /// <summary>Classe : couleur fixe de la part (la couleur suit l'entite) ; null = couleur selon l'ordre.</summary>
    public sealed record Part(string Libelle, int Nombre, string? Classe = null, string? Lien = null);
    public sealed record Camembert(string Titre, int Total, List<Part> Parts, string Sujet = "Systèmes d'exploitation", string Centre = "actifs", string? Lien = null, string? LienTitre = null);

    public List<(string Nom, string Type)> Cibles { get; private set; } = new();
    public HashSet<string> Selection { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public int PcActifs { get; private set; }
    public int ServeursActifs { get; private set; }
    public int TotalOrdinateurs { get; private set; }
    public bool InventaireDisponible { get; private set; }
    public List<Camembert> Camemberts { get; private set; } = new();
    /// <summary>BitLocker des postes de travail actifs : global en premier, puis un par domaine.</summary>
    public List<Camembert> CamembertsBitlocker { get; private set; } = new();
    /// <summary>Comptes utilisateurs des domaines selectionnes (dernier audit).</summary>
    public (int Total, int Actifs, int Privilegies, int Dormants, int SansExpiration) Comptes { get; private set; }
    public bool ComptesDisponibles { get; private set; }
    /// <summary>Usage des comptes actives : global en premier, puis un par domaine.</summary>
    public List<Camembert> CamembertsComptes { get; private set; } = new();
    public string LienUtilisateurs(params string[] filtres)
        => "/Utilisateurs?" + string.Join("&", new[] { "f=true" }.Concat(filtres)
            .Concat(Selection.Where(s => _db.Utilisateurs.Exists(x => x.Cible == s)).Select(d => "c=" + Uri.EscapeDataString(d))));

    /// <summary>Lien vers une page de liste, filtree sur les domaines donnes (clic sur une part ou un titre de camembert).</summary>
    private static string Lien(string page, IEnumerable<string> domaines, params string[] filtres)
        => page + "?" + string.Join("&", new[] { "f=true" }.Concat(filtres).Concat(domaines.Select(d => "c=" + Uri.EscapeDataString(d))));

    private static Camembert UsageComptes(string titre, IEnumerable<CompteUtilisateur> comptes, IReadOnlyCollection<string> domaines)
    {
        var actifs = comptes.Where(x => x.Actif).ToList();
        var parts = new[] { ("Actif", "Actif", "part-1", "actifs"), ("Inactif", "Inactif", "part-4", "inactifs"), ("Obsolete", "Obsolète", "part-2", "obsoletes"), ("Jamais utilise", "Jamais utilisé", "part-autres", "jamais") }
            .Select(x => new Part(x.Item2, actifs.Count(c => c.Usage == x.Item1), x.Item3, Lien("/Utilisateurs", domaines, "Etat=" + x.Item4))).Where(x => x.Nombre > 0).ToList();
        return new Camembert(titre, actifs.Count, parts, "Usage des comptes", "activés", LienTitre: Lien("/Utilisateurs", domaines, "Masquer=true"));
    }
    public string? DomaineUnique { get; private set; }

    /// <summary>Bloc « Statistiques globales » : affiche seulement si au moins deux domaines sont selectionnes.</summary>
    public bool StatistiquesGlobales { get; private set; }
    public Camembert? AnomaliesUtilisateurs { get; private set; }
    public Camembert? AnomaliesOrdinateurs { get; private set; }

    private static readonly (string Criticite, string Classe)[] OrdreCriticites =
    {
        (Criticites.Critique, "part-crit-critique"), (Criticites.Eleve, "part-crit-eleve"),
        (Criticites.Moyen, "part-crit-moyen"), (Criticites.ANettoyer, "part-crit-nettoyer"),
    };

    /// <summary>Objets (comptes ou ordinateurs) avec et sans anomalie au dernier audit, d'apres leur criticite enregistree (memes valeurs que les listes).</summary>
    private static Camembert PartAnomalies(string titre, string sujet, string centre, IReadOnlyCollection<string> criticites,
        string categorie, string pageListe, IReadOnlyCollection<string> domaines)
    {
        var lienAnomalies = Lien("/Anomalies", domaines, "Categorie=" + Uri.EscapeDataString(categorie));
        var parts = OrdreCriticites.Select(x => new Part(x.Criticite, criticites.Count(c => c == x.Criticite), x.Classe, lienAnomalies + "&Criticite=" + x.Criticite))
            .Where(x => x.Nombre > 0).ToList();
        var sans = criticites.Count(c => !Criticites.EstAnomalie(c));
        if (sans > 0) parts.Add(new Part("Sans anomalie", sans, "part-3", Lien(pageListe, domaines, "Criticite=sans")));
        return new Camembert(titre, criticites.Count, parts, sujet, centre, LienTitre: lienAnomalies);
    }

    private static Camembert Repartition(string titre, IEnumerable<Poste> postes, IReadOnlyCollection<string> domaines)
    {
        var liste = postes.ToList();
        var inconnus = liste.Count(x => string.IsNullOrWhiteSpace(x.Systeme));
        var groupes = liste.Where(x => !string.IsNullOrWhiteSpace(x.Systeme)).GroupBy(x => x.Systeme!.Trim())
            .Select(g => new Part(g.Key, g.Count())).OrderByDescending(x => x.Nombre).ThenBy(x => x.Libelle).ToList();
        // 5 systemes nommes au plus ; le reste dans « Autres », puis « Inconnu » (tous deux en gris, en fin de liste).
        var places = inconnus > 0 ? 5 : 6;
        if (groupes.Count > places)
            groupes = groupes.Take(places - 1).Append(new Part("Autres", groupes.Skip(places - 1).Sum(x => x.Nombre))).ToList();
        if (inconnus > 0) groupes.Add(new Part("Inconnu", inconnus));
        // Lien de chaque part : parc actif filtre sur le systeme (recherche) ; « Autres » et « Inconnu » : tout le parc actif.
        var lienActifs = Lien("/Parc", domaines, "Etat=actifs");
        groupes = groupes.Select(x => x with { Lien = x.Libelle == "Autres" ? lienActifs : x.Libelle == "Inconnu" ? lienActifs + "&Systeme=inconnu" : lienActifs + "&Recherche=" + Uri.EscapeDataString(x.Libelle.Length > 100 ? x.Libelle[..100] : x.Libelle) }).ToList();
        return new Camembert(titre, groupes.Sum(x => x.Nombre), groupes, LienTitre: lienActifs);
    }

    /// <summary>Postes de travail actifs (serveurs exclus, comme la regle d'audit) : cle de recuperation BitLocker presente ou non.</summary>
    private Camembert Bitlocker(string titre, IEnumerable<Poste> postes, string? domaine)
    {
        var liste = postes.Where(x => !x.Serveur).ToList();
        var doms = (domaine is null ? Selection.Where(s => _db.Postes.Exists(x => x.Cible == s)) : new[] { domaine }).ToList();
        var lienPostes = Lien("/Parc", doms, "k=postes", "Etat=actifs");
        var parts = new List<Part>
        {
            new("Clé BitLocker présente", liste.Count(x => x.BitLocker), "part-3", lienPostes + "&Bitlocker=oui"),
            new("Sans clé BitLocker", liste.Count(x => !x.BitLocker), "part-2", lienPostes + "&Bitlocker=non"),
        }.Where(x => x.Nombre > 0).ToList();
        return new Camembert(titre, liste.Count, parts, "BitLocker", "postes", lienPostes + "&Bitlocker=non", lienPostes);
    }

    public List<Courbes.Graphique> Graphiques { get; private set; } = new();
    public DateTime? DerniereMesure { get; private set; }
    public Execution? DerniereExecution { get; private set; }
    public bool AuditEnCours => _moteur.EnCours;
    public string HeureAudit { get; private set; } = "";
    public bool RienAConfigurer { get; private set; }

    public void OnGet()
    {
        if (!Courbes.Periodes.Contains(Periode)) Periode = 90;
        if (!Courbes.Pas.Contains(Pas)) Pas = "jour";
        var p = _db.LireParametres();
        HeureAudit = p.HeureAudit;
        var depuis = Periode == 0 ? DateTime.MinValue : DateTime.Today.AddDays(-Periode);
        var mesures = _db.Mesures.Find(m => m.Jour >= depuis).ToList();
        var domaines = _db.Domaines.Find(d => d.Actif).ToList();
        var serveurs = _db.Serveurs.Find(s => s.Actif).ToList();
        RienAConfigurer = domaines.Count == 0 && serveurs.Count == 0;
        Cibles = domaines.Select(d => (d.Nom, "Domaine")).Concat(serveurs.Select(s => (s.Nom, "Serveur"))).ToList();
        Selection = new HashSet<string>(Filtre ? Choix.Where(x => Cibles.Any(c => c.Nom.Equals(x, StringComparison.OrdinalIgnoreCase))) : Cibles.Select(c => c.Nom),
            StringComparer.OrdinalIgnoreCase);
        Graphiques = Courbes.Construire(mesures, domaines, serveurs, Pas).Where(g => Selection.Contains(g.Cible)).ToList();
        // Courbe globale des domaines selectionnes, en tete.
        if (Courbes.Somme("Tous les domaines sélectionnés", Graphiques.Where(g => g.Type == "Domaine").ToList()) is { } global)
            Graphiques.Insert(0, global);

        // Inventaire des ordinateurs des domaines selectionnes.
        var domainesChoisis = domaines.Where(d => Selection.Contains(d.Nom)).Select(d => d.Nom).ToList();
        if (domainesChoisis.Count == 1) DomaineUnique = domainesChoisis[0];
        var postes = _db.Postes.Find(x => domainesChoisis.Contains(x.Cible)).ToList();
        InventaireDisponible = postes.Count > 0;
        TotalOrdinateurs = postes.Count;
        var actifs = postes.Where(x => x.Actif && x.Usage == "Actif").ToList();
        PcActifs = actifs.Count(x => !x.Serveur);
        ServeursActifs = actifs.Count(x => x.Serveur);
        if (actifs.Count > 0)
        {
            var parDomaine = actifs.GroupBy(x => x.Cible).OrderBy(g => g.Key).ToList();
            // Toujours affiche, quel que soit le nombre de domaines selectionnes.
            Camemberts.Add(Repartition("Tous les domaines sélectionnés", actifs, domainesChoisis));
            Camemberts.AddRange(parDomaine.Select(g => Repartition(g.Key, g, new[] { g.Key })));
            if (actifs.Any(x => !x.Serveur))
            {
                CamembertsBitlocker.Add(Bitlocker("Tous les domaines sélectionnés", actifs, null));
                CamembertsBitlocker.AddRange(parDomaine.Where(g => g.Any(x => !x.Serveur)).Select(g => Bitlocker(g.Key, g, g.Key)));
            }
        }
        var comptes = _db.Utilisateurs.Find(x => domainesChoisis.Contains(x.Cible)).ToList();
        ComptesDisponibles = comptes.Count > 0;
        if (ComptesDisponibles)
        {
            Comptes = (comptes.Count, comptes.Count(x => x.Actif), comptes.Count(x => x.Actif && x.Privilegie),
                comptes.Count(UtilisateursModel.Dormant), comptes.Count(x => x.Actif && x.MdpNExpireJamais));
            if (Comptes.Actifs > 0)
            {
                CamembertsComptes.Add(UsageComptes("Tous les domaines sélectionnés", comptes, domainesChoisis));
                CamembertsComptes.AddRange(comptes.GroupBy(x => x.Cible).OrderBy(g => g.Key).Where(g => g.Any(x => x.Actif)).Select(g => UsageComptes(g.Key, g, new[] { g.Key })));
            }
        }
        // Statistiques globales (au moins deux domaines) : part des comptes et des ordinateurs avec ou sans anomalie, par criticite.
        StatistiquesGlobales = domainesChoisis.Count > 1;
        if (StatistiquesGlobales)
        {
            if (comptes.Count > 0)
                AnomaliesUtilisateurs = PartAnomalies("Utilisateurs globaux", "Anomalies des comptes", "comptes",
                    comptes.Select(x => x.Criticite).ToList(),
                    Categories.Utilisateurs, "/Utilisateurs", domainesChoisis);
            if (postes.Count > 0)
                AnomaliesOrdinateurs = PartAnomalies("Ordinateurs globaux", "Anomalies des ordinateurs", "ordinateurs",
                    postes.Select(x => x.Criticite).ToList(),
                    Categories.Ordinateurs, "/Parc", domainesChoisis);
        }
        DerniereMesure = mesures.Count == 0 ? null : mesures.Max(m => m.Jour);
        DerniereExecution = _db.Executions.Query().OrderByDescending(e => e.Debut).FirstOrDefault();
    }
}
