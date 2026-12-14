using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

public class SauvegardeModel : PageModel
{
    private const long TailleMax = 2 * 1024 * 1024;
    private readonly Sauvegarde _sauvegarde;
    private readonly Journal _journal;
    private readonly ActivationEntra _activation;
    private readonly ILogger<SauvegardeModel> _log;

    public SauvegardeModel(Sauvegarde sauvegarde, Journal journal, ActivationEntra activation, ILogger<SauvegardeModel> log)
    { _sauvegarde = sauvegarde; _journal = journal; _activation = activation; _log = log; }

    [BindProperty] public string? Phrase { get; set; }
    [BindProperty] public string? PhraseConfirmation { get; set; }
    [BindProperty] public bool InclureMicrosoft { get; set; } = true;
    [BindProperty] public IFormFile? Fichier { get; set; }
    [BindProperty] public bool ConfirmerRemplacement { get; set; }

    public void OnGet() { }

    public IActionResult OnPostExporter()
    {
        if (string.IsNullOrEmpty(Phrase) || Phrase.Length < Sauvegarde.LongueurMinPhrase)
            ModelState.AddModelError(nameof(Phrase), $"{Sauvegarde.LongueurMinPhrase} caractères minimum.");
        else if (Phrase != PhraseConfirmation)
            ModelState.AddModelError(nameof(PhraseConfirmation), "Les deux saisies ne correspondent pas.");
        if (!ModelState.IsValid) return Page();

        var contenu = _sauvegarde.Exporter(Phrase!, InclureMicrosoft);
        _journal.Ecrire("Configuration exportée", InclureMicrosoft ? "avec la connexion Microsoft" : "sans la connexion Microsoft");
        return File(contenu, "application/octet-stream", $"audit-configuration-{DateTime.Now:yyyyMMdd-HHmm}.auditcfg");
    }

    public async Task<IActionResult> OnPostImporterAsync()
    {
        if (Fichier is null || Fichier.Length == 0) ModelState.AddModelError(nameof(Fichier), "Choisissez un fichier.");
        else if (Fichier.Length > TailleMax) ModelState.AddModelError(nameof(Fichier), "Fichier trop volumineux.");
        if (string.IsNullOrEmpty(Phrase)) ModelState.AddModelError("PhraseImport", "Saisissez la phrase secrète.");
        if (!ConfirmerRemplacement) ModelState.AddModelError(nameof(ConfirmerRemplacement), "Cochez la case pour confirmer le remplacement.");
        if (!ModelState.IsValid) return Page();

        using var ms = new MemoryStream();
        await Fichier!.CopyToAsync(ms);
        try
        {
            var redemarrer = _sauvegarde.Importer(ms.ToArray(), Phrase!);
            _journal.Ecrire("Configuration importée", Fichier.FileName);
            if (redemarrer)
            {
                _activation.Appliquer();
                TempData["Succes"] = "Configuration importée. La connexion Microsoft a été mise à jour et appliquée.";
            }
            else TempData["Succes"] = "Configuration importée.";
        }
        catch (InvalidDataException e)
        {
            _journal.Ecrire("Import de configuration refusé", e.Message);
            TempData["Erreur"] = e.Message;
        }
        catch (Exception e)
        {
            _log.LogError(e, "Echec de l'import de configuration");
            TempData["Erreur"] = "L'import a échoué ; aucune modification n'a été appliquée.";
        }
        return RedirectToPage();
    }
}
