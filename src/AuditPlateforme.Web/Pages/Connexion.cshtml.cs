using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

/// <summary>
/// Connexion : Microsoft (Entra ID) pour tous ; compte Admin de secours uniquement depuis le serveur.
/// Depuis un autre poste, avec la connexion Microsoft configuree, on part directement chez Microsoft.
/// </summary>
[AllowAnonymous]
public class ConnexionModel : PageModel
{
    private readonly EtatPlateforme _etat;
    private readonly CompteSecours _compte;
    private readonly Journal _journal;

    public ConnexionModel(EtatPlateforme etat, CompteSecours compte, Journal journal) { _etat = etat; _compte = compte; _journal = journal; }

    [BindProperty(SupportsGet = true)] public string? Retour { get; set; }
    [BindProperty] public string? Identifiant { get; set; }
    [BindProperty] public string? MotDePasse { get; set; }
    public bool Local { get; private set; }
    public bool Microsoft => _etat.EntraActif;
    public string? Erreur { get; private set; }

    private string RetourSur => Retour is not null && Url.IsLocalUrl(Retour) && !Retour.StartsWith("/Connexion", StringComparison.OrdinalIgnoreCase) ? Retour : "/";

    public IActionResult OnGet()
    {
        Local = Valider.EstLocal(HttpContext);
        if (User.Identity?.IsAuthenticated == true) return LocalRedirect(RetourSur);
        if (Microsoft && !Local) return Challenge(new AuthenticationProperties { RedirectUri = RetourSur }, OpenIdConnectDefaults.AuthenticationScheme);
        return Page();
    }

    public IActionResult OnPostMicrosoft()
    {
        if (!Microsoft) return RedirectToPage();
        return Challenge(new AuthenticationProperties { RedirectUri = RetourSur }, OpenIdConnectDefaults.AuthenticationScheme);
    }

    public async Task<IActionResult> OnPostSecoursAsync()
    {
        Local = Valider.EstLocal(HttpContext);
        if (!Local) return NotFound();
        var r = _compte.Verifier(Identifiant, MotDePasse, out var attente);
        MotDePasse = null;
        if (r == CompteSecours.Resultat.Verrouille)
        {
            Erreur = $"Trop d'essais : réessayez dans {Math.Ceiling(attente.TotalMinutes)} minutes.";
            return Page();
        }
        if (r == CompteSecours.Resultat.Refuse)
        {
            _journal.Ecrire("Échec de connexion Admin de secours", "", "Serveur (localhost)");
            Erreur = "Identifiant ou mot de passe incorrect.";
            return Page();
        }
        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, CompteSecours.Principal(),
            new AuthenticationProperties { IsPersistent = false, AllowRefresh = false, ExpiresUtc = DateTimeOffset.UtcNow + CompteSecours.DureeSession });
        _journal.Ecrire("Connexion Admin de secours", "", "Admin (compte de secours)");
        return LocalRedirect(RetourSur);
    }
}
