using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

/// <summary>Onglet « Criticite serveurs de fichiers » : criticite de chaque motif d'anomalie NTFS. Administrateurs uniquement.</summary>
public class CriticiteServeursModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Journal _journal;
    public CriticiteServeursModel(BaseDonnees db, Journal journal) { _db = db; _journal = journal; }

    [BindProperty] public Dictionary<string, string> Choix { get; set; } = new();

    public void OnGet()
    {
        var p = _db.LireParametres();
        Choix = EnregistrementNtfs.MotifsReglables.ToDictionary(m => m.Cle, m => EnregistrementNtfs.CriticiteMotif(m.Cle, p));
    }

    public IActionResult OnPost()
    {
        var valeurs = new Dictionary<string, string>();
        foreach (var m in EnregistrementNtfs.MotifsReglables)
        {
            var v = Choix.TryGetValue(m.Cle, out var x) ? x ?? "" : null;
            if (v is null || !EnregistrementNtfs.ChoixNtfs.Contains(v)) { TempData["Erreur"] = "Formulaire incomplet : rechargez la page."; return RedirectToPage(); }
            if (v != m.Defaut) valeurs[m.Cle] = v;
        }
        var p = _db.LireParametres();
        p.CriticitesNtfs = valeurs;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Criticité des serveurs de fichiers modifiée", valeurs.Count == 0 ? "valeurs par défaut" : string.Join(", ", valeurs.Select(v => $"{v.Key}={(v.Value == "" ? "ignoré" : v.Value)}")));
        TempData["Succes"] = "Paramètres enregistrés. Ils s'appliqueront au prochain scan de chaque serveur de fichiers.";
        return RedirectToPage();
    }
}
