using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using AuditPlateforme.Web.Services;

namespace AuditPlateforme.Web.Pages;

[AllowAnonymous]
[ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
[IgnoreAntiforgeryToken]
public class ErrorModel : PageModel
{
    public string? RequestId { get; set; }
    public void OnGet() => RequestId = System.Diagnostics.Activity.Current?.Id ?? HttpContext.TraceIdentifier;
    public void OnPost() => OnGet();
}

[AllowAnonymous]
public class NonConfigureModel : PageModel
{
    public void OnGet() { }
}

[AllowAnonymous]
public class AccesRefuseModel : PageModel
{
    public string Raison { get; private set; } = "";
    public void OnGet(string? raison) => Raison = raison ?? "";
}

[AllowAnonymous]
public class DeconnecteModel : PageModel
{
    public void OnGet() { }
}

/// <summary>Deconnexion : POST uniquement (protection CSRF), session locale et Microsoft.</summary>
public class DeconnexionModel : PageModel
{
    private readonly EtatPlateforme _etat;
    private readonly Journal _journal;
    public DeconnexionModel(EtatPlateforme etat, Journal journal) { _etat = etat; _journal = journal; }

    public IActionResult OnGet() => RedirectToPage("/Index");

    public IActionResult OnPost()
    {
        // Ecrit avant la fermeture de session, tant que l'identite est encore connue.
        if (User.Identity?.IsAuthenticated == true) _journal.Ecrire("Déconnexion");
        // Compte de secours ou connexion Microsoft non configuree : session locale seulement.
        if (_etat.ModeConfiguration || !_etat.EntraActif || User.HasClaim(CompteSecours.ClaimMode, CompteSecours.ModeSecours))
            return SignOut(new AuthenticationProperties { RedirectUri = "/Deconnecte" }, CookieAuthenticationDefaults.AuthenticationScheme);
        return SignOut(new AuthenticationProperties { RedirectUri = "/Deconnecte" },
            CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme);
    }
}
