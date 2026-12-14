using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Localization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

/// <summary>Choix de la langue de l'interface, memorise un an dans le navigateur de l'utilisateur.</summary>
[AllowAnonymous]
public class LangueModel : PageModel
{
    public IActionResult OnGet() => Redirect("/");

    public IActionResult OnPost(string langue, string? retour)
    {
        if (!Traducteur.Langues.Contains(langue)) return BadRequest();
        Response.Cookies.Append(Traducteur.Cookie,
            CookieRequestCultureProvider.MakeCookieValue(new RequestCulture(langue)),
            new CookieOptions { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/", Expires = DateTimeOffset.UtcNow.AddYears(1), IsEssential = true });
        // Retour uniquement vers une page de ce site (pas de redirection ouverte).
        return LocalRedirect(!string.IsNullOrEmpty(retour) && Url.IsLocalUrl(retour) ? retour : "/");
    }
}
