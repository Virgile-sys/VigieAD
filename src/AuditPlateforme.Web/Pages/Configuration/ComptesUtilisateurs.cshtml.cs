using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

/// <summary>
/// Parametrage des comptes utilisateurs. Onglet « Criticite utilisateurs » : seuils obsolete / critique et OU
/// des comptes d'administration, de service et des utilisateurs. Administrateurs uniquement (dossier Configuration).
/// </summary>
public class ComptesUtilisateursModel : PageModel
{
    private const int MaxOus = 100;
    private readonly BaseDonnees _db;
    private readonly Journal _journal;
    public ComptesUtilisateursModel(BaseDonnees db, Journal journal) { _db = db; _journal = journal; }

    public class Formulaire
    {
        public int JoursInactif { get; set; }
        public int JoursObsolete { get; set; }
        public int JoursCritique { get; set; }
        public bool IgnorerMdpNExpireJamais { get; set; }
        public bool IgnorerAgeMdpServices { get; set; }
        public string? OusAdministrateurs { get; set; }
        public string? OusServices { get; set; }
        public string? OusUtilisateurs { get; set; }
    }

    [BindProperty] public Formulaire Form { get; set; } = new();
    /// <summary>OU relevees au dernier audit : domaine, nom distinctif, comptes actives, total, type actuel.</summary>
    public List<(string Domaine, string Ou, int Actifs, int Total, string Type)> OusObservees { get; private set; } = new();
    public Dictionary<string, int> ParType { get; private set; } = new();
    public bool ComptesDisponibles { get; private set; }

    private void Charger(bool garderFormulaire)
    {
        var p = _db.LireParametres();
        if (!garderFormulaire)
            Form = new Formulaire
            {
                JoursInactif = p.ComptesJoursInactif ?? p.JoursInactif, JoursObsolete = p.ComptesJoursObsolete ?? p.JoursObsolete, JoursCritique = p.ComptesJoursCritique, IgnorerMdpNExpireJamais = p.ComptesIgnorerMdpNExpireJamais, IgnorerAgeMdpServices = p.ComptesIgnorerAgeMdpServices,
                OusAdministrateurs = string.Join("\n", p.OusAdministrateurs), OusServices = string.Join("\n", p.OusServices),
                OusUtilisateurs = string.Join("\n", p.OusUtilisateurs),
            };
        var classement = new ClassementComptes(p);
        var comptes = _db.Utilisateurs.FindAll().Select(x => new { x.Cible, x.Emplacement, x.Actif }).ToList();
        ComptesDisponibles = comptes.Count > 0;
        OusObservees = comptes.GroupBy(x => (x.Cible, x.Emplacement ?? ""))
            .Select(g => (g.Key.Cible, g.Key.Item2, g.Count(x => x.Actif), g.Count(), classement.Type(g.Key.Item2)))
            .OrderBy(x => x.Cible, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => string.Join(",", x.Item2.Split(',').Reverse()), StringComparer.OrdinalIgnoreCase).ToList();
        ParType = OusObservees.GroupBy(x => x.Type).ToDictionary(g => g.Key, g => g.Sum(x => x.Actifs));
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
                var court = l.Length > 80 ? l[..80] + "…" : l;
                ModelState.AddModelError(champ, $"{libelle} : « {court} » n'est pas un nom distinctif d'OU valide (ex. OU=Admins,DC=contoso,DC=local).");
                return null;
            }
            if (!liste.Contains(n, StringComparer.OrdinalIgnoreCase)) liste.Add(n);
        }
        return liste;
    }

    public IActionResult OnPost()
    {
        var p = _db.LireParametres();
        // Choix libres (decision de l'utilisateur) : seul un nombre negatif, qui n'a pas de sens, est refuse. 0 = pas de seuil.
        if (Form.JoursInactif < 0) ModelState.AddModelError("Form.JoursInactif", "Nombre de jours positif, ou 0 pour aucun seuil.");
        if (Form.JoursObsolete < 0) ModelState.AddModelError("Form.JoursObsolete", "Nombre de jours positif, ou 0 pour aucun seuil.");
        if (Form.JoursCritique < 0) ModelState.AddModelError("Form.JoursCritique", "Nombre de jours positif, ou 0 pour aucun seuil.");
        var admins = Lire(Form.OusAdministrateurs, "Form.OusAdministrateurs", "Administrateurs");
        var services = Lire(Form.OusServices, "Form.OusServices", "Services");
        var utilisateurs = Lire(Form.OusUtilisateurs, "Form.OusUtilisateurs", "Utilisateurs");
        if (admins is not null && services is not null && utilisateurs is not null)
        {
            var doublons = admins.Concat(services).Concat(utilisateurs).GroupBy(x => x, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
            if (doublons.Count > 0) ModelState.AddModelError("", "Une même OU ne peut pas avoir deux types : " + string.Join(" ; ", doublons.Take(3)));
        }
        if (!ModelState.IsValid) { Charger(true); return Page(); }

        p.ComptesJoursInactif = Form.JoursInactif;
        p.ComptesJoursObsolete = Form.JoursObsolete;
        p.ComptesJoursCritique = Form.JoursCritique;
        p.ComptesIgnorerMdpNExpireJamais = Form.IgnorerMdpNExpireJamais;
        p.ComptesIgnorerAgeMdpServices = Form.IgnorerMdpNExpireJamais && Form.IgnorerAgeMdpServices; // sans effet sans la premiere option
        p.OusAdministrateurs = admins!; p.OusServices = services!; p.OusUtilisateurs = utilisateurs!;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Criticité des comptes utilisateurs modifiée",
            $"Inactif {(p.ComptesJoursInactif == 0 ? "aucun seuil" : p.ComptesJoursInactif + " j")}, obsolète {(p.ComptesJoursObsolete == 0 ? "aucun seuil" : p.ComptesJoursObsolete + " j")}, critique {(p.ComptesJoursCritique == 0 ? "désactivé" : p.ComptesJoursCritique + " j")}, « n'expire jamais » {(p.ComptesIgnorerMdpNExpireJamais ? "ignoré (comptes de service)" : "pénalisé")}, ancienneté du mot de passe des comptes de service {(p.ComptesIgnorerAgeMdpServices ? "IGNORÉE" : "pénalisée")}, OU : {admins!.Count} admin, {services!.Count} service, {utilisateurs!.Count} utilisateurs");
        TempData["Succes"] = "Paramètres enregistrés. Le type de compte est appliqué tout de suite ; les seuils et les scores seront recalculés au prochain audit.";
        return RedirectToPage();
    }
}
