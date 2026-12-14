using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

public class ComptesModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly Journal _journal;
    public ComptesModel(BaseDonnees db, ProtecteurSecrets secrets, Journal journal) { _db = db; _secrets = secrets; _journal = journal; }

    public class Formulaire
    {
        public string? Id { get; set; }
        public string Libelle { get; set; } = "";
        public string Identifiant { get; set; } = "";
        public string? MotDePasse { get; set; }
        public string? Description { get; set; }
    }

    [BindProperty] public Formulaire Form { get; set; } = new();
    public List<CompteService> Comptes { get; private set; } = new();
    public bool Edition => !string.IsNullOrEmpty(Form.Id);

    private void Charger() => Comptes = _db.Comptes.FindAll().OrderBy(c => c.Libelle).ToList();

    public IActionResult OnGet(string? id)
    {
        Charger();
        if (Ids.Lire(id) is { } oid)
        {
            var c = _db.Comptes.FindById(oid);
            if (c is null) return NotFound();
            Form = new Formulaire { Id = id, Libelle = c.Libelle, Identifiant = c.Identifiant, Description = c.Description };
        }
        return Page();
    }

    public IActionResult OnPostEnregistrer()
    {
        Charger();
        Form.Libelle = Form.Libelle?.Trim() ?? "";
        Form.Identifiant = Form.Identifiant?.Trim() ?? "";
        var oid = Ids.Lire(Form.Id);
        var existant = oid is null ? null : _db.Comptes.FindById(oid);
        if (Form.Id is not null && existant is null) return NotFound();

        if (!Valider.Libelle(Form.Libelle)) ModelState.AddModelError("Form.Libelle", "Libellé invalide (64 caractères max, sans caractères spéciaux).");
        else if (Comptes.Any(c => c.Libelle.Equals(Form.Libelle, StringComparison.OrdinalIgnoreCase) && c.Id != oid))
            ModelState.AddModelError("Form.Libelle", "Ce libellé existe déjà.");
        if (!Valider.Compte(Form.Identifiant)) ModelState.AddModelError("Form.Identifiant", "Format attendu : DOMAINE\\utilisateur, domaine.local\\utilisateur ou utilisateur@domaine.");
        if (existant is null && string.IsNullOrEmpty(Form.MotDePasse)) ModelState.AddModelError("Form.MotDePasse", "Le mot de passe est obligatoire.");
        if (Form.MotDePasse?.Length > 256) ModelState.AddModelError("Form.MotDePasse", "Mot de passe trop long.");
        if ((Form.Description?.Length ?? 0) > 200) ModelState.AddModelError("Form.Description", "200 caractères maximum.");
        if (!ModelState.IsValid) return Page();

        var c = existant ?? new CompteService();
        c.Libelle = Form.Libelle;
        c.Identifiant = Form.Identifiant;
        c.Description = Form.Description?.Trim() ?? "";
        if (!string.IsNullOrEmpty(Form.MotDePasse)) c.MotDePasseProtege = _secrets.Proteger(Form.MotDePasse);
        c.ModifieLe = DateTime.UtcNow;
        _db.Comptes.Upsert(c);

        var mdp = string.IsNullOrEmpty(Form.MotDePasse) ? "" : " (mot de passe modifié)";
        _journal.Ecrire(existant is null ? "Compte d'audit ajouté" : "Compte d'audit modifié", $"{c.Libelle} : {c.Identifiant}{mdp}");
        TempData["Succes"] = $"Compte « {c.Libelle} » enregistré.";
        return RedirectToPage();
    }

    public IActionResult OnPostSupprimer(string id)
    {
        if (Ids.Lire(id) is not { } oid || _db.Comptes.FindById(oid) is not { } c) return NotFound();
        var utilise = _db.Domaines.FindAll().Where(d => d.CompteServiceId == oid).Select(d => d.Nom)
            .Concat(_db.Serveurs.FindAll().Where(s => s.CompteServiceId == oid).Select(s => s.Nom)).ToList();
        if (utilise.Count > 0)
        {
            TempData["Erreur"] = $"Impossible de supprimer « {c.Libelle} » : utilisé par « {string.Join(", ", utilise)} ».";
            return RedirectToPage();
        }
        _db.Comptes.Delete(oid);
        _journal.Ecrire("Compte d'audit supprimé", c.Libelle);
        TempData["Succes"] = $"Compte « {c.Libelle} » supprimé.";
        return RedirectToPage();
    }
}
