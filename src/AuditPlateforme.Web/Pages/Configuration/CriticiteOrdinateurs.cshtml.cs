using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

/// <summary>
/// Onglet « Criticite ordinateurs » : points et criticite minimale par famille de systeme (postes, serveurs), absence de BitLocker,
/// OU des postes et des serveurs. Administrateurs uniquement (dossier Configuration).
/// </summary>
public class CriticiteOrdinateursModel : PageModel
{
    private const int MaxOus = 100;
    private readonly BaseDonnees _db;
    private readonly Journal _journal;
    public CriticiteOrdinateursModel(BaseDonnees db, Journal journal) { _db = db; _journal = journal; }

    [BindProperty] public List<RegleSysteme> Regles { get; set; } = new();
    [BindProperty] public int JoursInactif { get; set; }
    [BindProperty] public int JoursObsolete { get; set; }
    [BindProperty] public int JoursCritique { get; set; }
    [BindProperty] public string? OusPostes { get; set; }
    [BindProperty] public string? OusServeurs { get; set; }

    /// <summary>OU relevees au dernier audit : domaine, nom distinctif, actives, total, type par OU (null = d'apres le systeme).</summary>
    public List<(string Domaine, string Ou, int Actifs, int Total, bool? Serveur)> OusObservees { get; private set; } = new();
    public bool InventaireDisponible { get; private set; }

    public static CatalogueSystemes.Definition Definition(string cle) => CatalogueSystemes.Tous.First(d => d.Cle == cle);

    private void Charger(bool garder)
    {
        var p = _db.LireParametres();
        if (!garder)
        {
            var eff = CatalogueSystemes.Effectives(p);
            Regles = CatalogueSystemes.Tous.Select(d => eff[d.Cle]).ToList();
            JoursInactif = p.JoursInactif; JoursObsolete = p.JoursObsolete; JoursCritique = p.OrdinateursJoursCritique;
            OusPostes = string.Join("\n", p.OusPostes);
            OusServeurs = string.Join("\n", p.OusServeurs);
        }
        var classement = new ClassementOrdinateurs(p);
        var postes = _db.Postes.FindAll().Select(x => new { x.Cible, x.Emplacement, x.Actif }).ToList();
        InventaireDisponible = postes.Count > 0;
        OusObservees = postes.GroupBy(x => (x.Cible, x.Emplacement ?? ""))
            .Select(g => (g.Key.Cible, g.Key.Item2, g.Count(x => x.Actif), g.Count(), classement.ParOu(g.Key.Item2)))
            .OrderBy(x => x.Cible, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => string.Join(",", x.Item2.Split(',').Reverse()), StringComparer.OrdinalIgnoreCase).ToList();
    }

    public void OnGet() => Charger(false);

    private List<string>? Lire(string? texte, string champ, string libelle)
    {
        var liste = new List<string>();
        var lignes = (texte ?? "").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (lignes.Length > MaxOus) { ModelState.AddModelError(champ, $"{MaxOus} OU au plus."); return null; }
        foreach (var l in lignes)
        {
            var n = ClassementComptes.Normaliser(l);
            if (n is null)
            {
                ModelState.AddModelError(champ, $"{libelle} : « {(l.Length > 80 ? l[..80] + "…" : l)} » n'est pas un nom distinctif d'OU valide (ex. OU=Serveurs,DC=contoso,DC=local).");
                return null;
            }
            if (!liste.Contains(n, StringComparer.OrdinalIgnoreCase)) liste.Add(n);
        }
        return liste;
    }

    public IActionResult OnPost()
    {
        // Seules les familles connues sont acceptees ; les valeurs hors bornes sont refusees (pas silencieusement corrigees).
        var regles = new List<RegleSysteme>();
        foreach (var d in CatalogueSystemes.Tous)
        {
            var r = Regles.FirstOrDefault(x => x.Cle == d.Cle);
            if (r is null) { ModelState.AddModelError("", "Formulaire incomplet : rechargez la page."); break; }
            if (r.Points is < 0 or > 100) ModelState.AddModelError("", $"{d.Libelle} : points entre 0 et 100.");
            r.CriticiteMin ??= "";
            if (!CatalogueSystemes.CriticitesMin.Contains(r.CriticiteMin)) ModelState.AddModelError("", $"{d.Libelle} : criticité inconnue.");
            regles.Add(new RegleSysteme { Cle = d.Cle, Points = r.Points, CriticiteMin = r.CriticiteMin, Obsolete = !d.BitLocker && r.Obsolete });
        }
        if (JoursInactif < 0) ModelState.AddModelError(nameof(JoursInactif), "Nombre de jours positif, ou 0 pour aucun seuil.");
        if (JoursCritique < 0) ModelState.AddModelError(nameof(JoursCritique), "Nombre de jours positif, ou 0 pour aucun seuil.");
        if (JoursObsolete < 0) ModelState.AddModelError(nameof(JoursObsolete), "Nombre de jours positif, ou 0 pour aucun seuil.");
        var postes = Lire(OusPostes, nameof(OusPostes), "Postes");
        var serveurs = Lire(OusServeurs, nameof(OusServeurs), "Serveurs");
        if (postes is not null && serveurs is not null)
        {
            var doublons = postes.Intersect(serveurs, StringComparer.OrdinalIgnoreCase).ToList();
            if (doublons.Count > 0) ModelState.AddModelError("", "Une même OU ne peut pas être à la fois postes et serveurs : " + string.Join(" ; ", doublons.Take(3)));
        }
        foreach (var k in ModelState.Keys.Where(k => k.StartsWith("Regles[")).ToList()) ModelState.Remove(k);
        if (!ModelState.IsValid) { Charger(true); return Page(); }

        var p = _db.LireParametres();
        p.ReglesOrdinateurs = regles;
        p.JoursInactif = JoursInactif; p.JoursObsolete = JoursObsolete; p.OrdinateursJoursCritique = JoursCritique;
        p.OusPostes = postes!; p.OusServeurs = serveurs!;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Criticité des ordinateurs modifiée",
            string.Join(", ", regles.Select(r => $"{r.Cle}={r.Points}{(r.CriticiteMin != "" ? "/" + r.CriticiteMin : "")}{(r.Obsolete ? "/obs" : "")}"))
            + $" ; inactif {JoursInactif} j, obsolète {JoursObsolete} j, critique {(JoursCritique == 0 ? "désactivé" : JoursCritique + " j")} ; OU : {postes!.Count} postes, {serveurs!.Count} serveurs");
        TempData["Succes"] = "Paramètres enregistrés. Les scores, les criticités et le type des ordinateurs seront recalculés au prochain audit.";
        return RedirectToPage();
    }
}
