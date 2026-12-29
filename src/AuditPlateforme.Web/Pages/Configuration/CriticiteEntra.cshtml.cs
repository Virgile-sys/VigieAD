using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

/// <summary>Onglet « Criticite Entra ID » : points des regles des comptes Entra ID et seuils de criticite. Administrateurs uniquement.</summary>
public class CriticiteEntraModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Journal _journal;
    public CriticiteEntraModel(BaseDonnees db, Journal journal) { _db = db; _journal = journal; }

    [BindProperty] public Dictionary<string, int> Points { get; set; } = new();
    [BindProperty] public int SeuilCritique { get; set; }
    [BindProperty] public int SeuilEleve { get; set; }
    [BindProperty] public int SeuilMoyen { get; set; }
    public Parametres P { get; private set; } = new();

    private void Charger()
    {
        P = _db.LireParametres();
        Points = CollecteEntra.ReglesPoints.ToDictionary(r => r.Cle, r => CollecteEntra.Points(P, r.Cle));
        SeuilCritique = P.EntraSeuilCritique; SeuilEleve = P.EntraSeuilEleve; SeuilMoyen = P.EntraSeuilMoyen;
    }

    public void OnGet() => Charger();

    public IActionResult OnPostDefaut()
    {
        var p = _db.LireParametres();
        p.PointsEntra = new();
        p.EntraSeuilCritique = 60; p.EntraSeuilEleve = 35; p.EntraSeuilMoyen = 15;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Criticité Entra ID modifiée", "valeurs par défaut");
        TempData["Succes"] = "Valeurs par défaut rétablies. Elles s'appliqueront au prochain audit.";
        return RedirectToPage();
    }

    public IActionResult OnPost()
    {
        var valeurs = new Dictionary<string, int>();
        foreach (var r in CollecteEntra.ReglesPoints)
        {
            if (!Points.TryGetValue(r.Cle, out var v)) { TempData["Erreur"] = "Formulaire incomplet : rechargez la page."; return RedirectToPage(); }
            if (v is < 0 or > 100) ModelState.AddModelError("", $"{r.Libelle} : points entre 0 et 100.");
            if (v != r.Defaut) valeurs[r.Cle] = v;
        }
        if (SeuilCritique is < 0 or > 100 || SeuilEleve is < 0 or > 100 || SeuilMoyen is < 0 or > 100)
            ModelState.AddModelError("", "Seuils entre 0 et 100 (0 = aucun seuil).");
        else if ((SeuilCritique > 0 && SeuilEleve > 0 && SeuilEleve >= SeuilCritique) || (SeuilEleve > 0 && SeuilMoyen > 0 && SeuilMoyen >= SeuilEleve))
            ModelState.AddModelError("", "Les seuils doivent décroître : CRITIQUE > ÉLEVÉE > MOYENNE.");
        foreach (var k in ModelState.Keys.Where(k => k.StartsWith("Points[")).ToList()) ModelState.Remove(k);
        if (!ModelState.IsValid) { P = _db.LireParametres(); return Page(); }

        var p = _db.LireParametres();
        p.PointsEntra = valeurs;
        p.EntraSeuilCritique = SeuilCritique; p.EntraSeuilEleve = SeuilEleve; p.EntraSeuilMoyen = SeuilMoyen;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Criticité Entra ID modifiée",
            (valeurs.Count == 0 ? "points par défaut" : string.Join(", ", valeurs.Select(v => $"{v.Key}={v.Value}"))) + $" ; seuils {SeuilCritique}/{SeuilEleve}/{SeuilMoyen}");
        TempData["Succes"] = "Paramètres enregistrés. Les scores et criticités des comptes Entra ID seront recalculés au prochain audit.";
        return RedirectToPage();
    }
}
