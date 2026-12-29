using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

public class AuditsModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly MoteurAudit _moteur;
    private readonly Journal _journal;
    private readonly Traducteur _t;
    private readonly IHostApplicationLifetime _vie;

    public AuditsModel(BaseDonnees db, MoteurAudit moteur, Journal journal, Traducteur t, IHostApplicationLifetime vie)
    { _db = db; _moteur = moteur; _journal = journal; _t = t; _vie = vie; }

    public List<Execution> Executions { get; private set; } = new();
    public bool EnCours => _moteur.EnCours;
    public string? Etape => _moteur.Etape;
    public IReadOnlyList<(DateTime Heure, string Texte)> Etapes => _moteur.Etapes;
    public string HeureAudit { get; private set; } = "";

    public void OnGet()
    {
        Executions = _db.Executions.Query().OrderByDescending(e => e.Debut).Limit(30).ToList();
        HeureAudit = _db.LireParametres().HeureAudit;
    }

    /// <summary>Fragment « etat + historique » pour le bouton Actualiser (sans recharger la page).</summary>
    public IActionResult OnGetSuivi()
    {
        OnGet();
        return Partial("_SuiviAudits", this);
    }

    public IActionResult OnPostLancer(bool rapports, string? perimetre)
    {
        perimetre = MoteurAudit.Perimetres.Liste.Contains(perimetre) ? perimetre! : MoteurAudit.Perimetres.Tous;
        if (!_moteur.Demarrer("Manuel", rapports, _vie.ApplicationStopping, perimetre))
        {
            TempData["Erreur"] = _t["Un audit est déjà en cours."];
            return RedirectToPage();
        }
        _journal.Ecrire("Audit lancé manuellement", MoteurAudit.Perimetres.Libelle(perimetre) + (rapports ? ", avec envoi des rapports" : ", sans envoi des rapports"));
        TempData["Succes"] = _t["Audit lancé. Utilisez le bouton Actualiser pour suivre son avancement."];
        return RedirectToPage();
    }
}
