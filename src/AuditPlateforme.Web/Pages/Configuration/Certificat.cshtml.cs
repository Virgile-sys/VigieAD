using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

public class CertificatModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly CertificatHttps _cert;
    private readonly Journal _journal;

    public CertificatModel(BaseDonnees db, CertificatHttps cert, Journal journal) { _db = db; _cert = cert; _journal = journal; }

    public class Formulaire
    {
        public string Autorite { get; set; } = "";
        public string Modele { get; set; } = "";
        public string Noms { get; set; } = "";
    }

    [BindProperty] public Formulaire Saisie { get; set; } = new();
    public CertificatHttps.Presente? Actuel { get; private set; }
    public CertificatHttps.EtatTache? Tache { get; private set; }
    public string? Script { get; private set; }
    public string Hote { get; private set; } = "";
    /// <summary>Script deja lance avec succes : certificat de la PKI valide, couvrant l'adresse du site, renouvellement passe sans echec ces 3 derniers jours.</summary>
    public bool Fonctionnel => Actuel is { AutoSigne: false, ARenouveler: false } a && Couvre(a.Noms, Hote)
        && Tache is { Date: { } d } t && t.Resultat != "Echec" && DateTime.Now - d < TimeSpan.FromDays(3);
    /// <summary>Parametres modifies a l'instant : le nouveau script doit rester affiche.</summary>
    public bool ScriptModifie { get; private set; }

    private static bool Couvre(IReadOnlyList<string> noms, string hote) => noms.Any(n =>
        string.Equals(n, hote, StringComparison.OrdinalIgnoreCase)
        || (n.StartsWith("*.") && hote.EndsWith(n[1..], StringComparison.OrdinalIgnoreCase) && hote.Count(c => c == '.') == n.Count(c => c == '.')));
    public int Port { get; private set; }

    private async Task Charger(Parametres p, bool remplir)
    {
        (Hote, Port) = CertificatHttps.Cible(p, Request);
        Actuel = await _cert.SonderAsync(Hote, Port);
        Tache = _cert.LireEtat();
        if (remplir)
            Saisie = new Formulaire
            {
                Autorite = p.CertAutorite,
                Modele = p.CertModele,
                Noms = p.CertNoms.Count > 0 ? string.Join(Environment.NewLine, p.CertNoms) : Hote,
            };
        if (CertificatHttps.AutoriteValide(p.CertAutorite) && CertificatHttps.ModeleValide(p.CertModele) && p.CertNoms.Count > 0)
            Script = _cert.GenererScript(p);
    }

    public async Task OnGetAsync() { ScriptModifie = TempData["ScriptModifie"] is true; await Charger(_db.LireParametres(), true); }

    public async Task<IActionResult> OnPostAsync()
    {
        var p = _db.LireParametres();
        var autorite = Saisie.Autorite?.Trim() ?? "";
        var modele = Saisie.Modele?.Trim() ?? "";
        var noms = (Saisie.Noms ?? "").Split(new[] { '\r', '\n', ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(n => n.ToLowerInvariant()).Distinct().ToList();
        if (!CertificatHttps.AutoriteValide(autorite))
            ModelState.AddModelError("Saisie.Autorite", "Format attendu : serveur\\nom de l'autorité, ex. pki01.mondomaine.local\\MonDomaine-CA.");
        if (!CertificatHttps.ModeleValide(modele))
            ModelState.AddModelError("Saisie.Modele", "Nom court du modèle attendu (lettres, chiffres, - et _), ex. ServeurWebAudit.");
        if (noms.Count is 0 or > 10 || !noms.All(Valider.Hote))
            ModelState.AddModelError("Saisie.Noms", "Entre 1 et 10 noms DNS valides.");
        if (!ModelState.IsValid) { await Charger(p, false); return Page(); }
        p.CertAutorite = autorite;
        p.CertModele = modele;
        p.CertNoms = noms;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Paramètres du certificat HTTPS modifiés", $"{autorite} / {modele} / {string.Join(", ", noms)}");
        TempData["Succes"] = "Paramètres enregistrés. Lancez le script ci-dessous sur le serveur.";
        TempData["ScriptModifie"] = true;
        return RedirectToPage();
    }

    public IActionResult OnPostIgnorer(string? retour)
    {
        Response.Cookies.Append(CertificatHttps.CookieIgnore, "1", new CookieOptions
        {
            Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/", IsEssential = true,
            Expires = DateTimeOffset.UtcNow.AddDays(30),
        });
        return LocalRedirect(retour is not null && Url.IsLocalUrl(retour) ? retour : "/");
    }

    public IActionResult OnPostVerifier()
    {
        _cert.OublierCache();
        return RedirectToPage();
    }
}
