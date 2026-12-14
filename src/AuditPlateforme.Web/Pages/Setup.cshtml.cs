using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

/// <summary>
/// Premier lancement : definition du mot de passe du compte Admin de secours. Accessible uniquement
/// depuis le serveur, tant qu'aucun mot de passe n'existe ou si le fichier RECONFIGURER a ete depose
/// (reinitialisation du mot de passe par un administrateur du serveur).
/// </summary>
[AllowAnonymous]
public class SetupModel : PageModel
{
    private readonly EtatPlateforme _etat;
    private readonly BaseDonnees _db;
    private readonly CompteSecours _compte;
    private readonly Journal _journal;
    private readonly ActivationEntra _activation;
    private readonly CheminsApplication _chemins;

    public SetupModel(EtatPlateforme etat, BaseDonnees db, CompteSecours compte, Journal journal, ActivationEntra activation, CheminsApplication chemins)
    { _etat = etat; _db = db; _compte = compte; _journal = journal; _activation = activation; _chemins = chemins; }

    [BindProperty] public string? MotDePasse { get; set; }
    [BindProperty] public string? Confirmation { get; set; }
    public bool Reinitialisation { get; private set; }
    public bool Termine { get; private set; }

    private bool Autorise => _etat.ModeConfiguration && Valider.EstLocal(HttpContext);

    public IActionResult OnGet()
    {
        if (!Autorise) return NotFound();
        Reinitialisation = _db.LireParametres().AdminSecoursEmpreinte is not null;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!Autorise) return NotFound();
        Reinitialisation = _db.LireParametres().AdminSecoursEmpreinte is not null;
        if (CompteSecours.Controler(MotDePasse, Confirmation) is string erreur)
        {
            ModelState.AddModelError(nameof(MotDePasse), erreur);
            return Page();
        }
        _compte.Definir(MotDePasse!);
        if (System.IO.File.Exists(_chemins.FichierReconfiguration))
            System.IO.File.Delete(_chemins.FichierReconfiguration);
        _journal.Ecrire(Reinitialisation ? "Mot de passe Admin de secours réinitialisé" : "Mot de passe Admin de secours défini", "", "Serveur (localhost)");
        MotDePasse = Confirmation = null;
        // Sortie du mode configuration sans redemarrage, puis session Admin ouverte directement.
        _etat.ModeConfiguration = false;
        _activation.Appliquer(); // cas RECONFIGURER : la connexion Microsoft deja configuree redevient active
        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, CompteSecours.Principal(),
            new AuthenticationProperties { IsPersistent = false, AllowRefresh = false, ExpiresUtc = DateTimeOffset.UtcNow + CompteSecours.DureeSession });
        _journal.Ecrire("Connexion Admin de secours", "", "Admin (compte de secours)");
        TempData["Succes"] = "Mot de passe enregistré. Vous êtes connecté avec le compte Admin de secours.";
        return Redirect("/");
    }
}
