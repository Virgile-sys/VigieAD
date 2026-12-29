using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

public class DomainesModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Journal _journal;
    private readonly TestAccesAD _test;
    public DomainesModel(BaseDonnees db, Journal journal, TestAccesAD test) { _db = db; _journal = journal; _test = test; }

    public class Formulaire
    {
        public string? Id { get; set; }
        public string Nom { get; set; } = "";
        public string ControleurDomaine { get; set; } = "";
        public string? CompteId { get; set; }
        public bool AuditComptes { get; set; } = true;
        public bool AuditOrdinateurs { get; set; } = true;
        public bool Actif { get; set; } = true;
    }

    [BindProperty] public Formulaire Form { get; set; } = new();
    public List<DomaineAD> Domaines { get; private set; } = new();
    public Dictionary<LiteDB.ObjectId, string> Comptes { get; private set; } = new();
    public bool Edition => !string.IsNullOrEmpty(Form.Id);

    private void Charger()
    {
        Domaines = _db.Domaines.FindAll().OrderBy(d => d.Nom).ToList();
        Comptes = _db.Comptes.FindAll().OrderBy(c => c.Libelle).ToDictionary(c => c.Id, c => c.Libelle);
    }

    public IActionResult OnGet(string? id)
    {
        Charger();
        if (Ids.Lire(id) is { } oid)
        {
            var d = _db.Domaines.FindById(oid);
            if (d is null) return NotFound();
            Form = new Formulaire
            {
                Id = id, Nom = d.Nom, ControleurDomaine = d.ControleurDomaine, CompteId = d.CompteServiceId?.ToString(),
                AuditComptes = d.AuditComptes, AuditOrdinateurs = d.AuditOrdinateurs, Actif = d.Actif,
            };
        }
        return Page();
    }

    public async Task<IActionResult> OnPostEnregistrerAsync()
    {
        Charger();
        Form.Nom = Form.Nom?.Trim().ToLowerInvariant() ?? "";
        Form.ControleurDomaine = Form.ControleurDomaine?.Trim() ?? "";
        var oid = Ids.Lire(Form.Id);
        var existant = oid is null ? null : _db.Domaines.FindById(oid);
        if (Form.Id is not null && existant is null) return NotFound();
        var compteId = Ids.Lire(Form.CompteId);

        if (!Valider.Fqdn(Form.Nom)) ModelState.AddModelError("Form.Nom", "Nom DNS complet attendu, ex. contoso.local.");
        else if (Domaines.Any(d => d.Nom == Form.Nom && d.Id != oid)) ModelState.AddModelError("Form.Nom", "Ce domaine existe déjà.");
        if (!Valider.Hote(Form.ControleurDomaine)) ModelState.AddModelError("Form.ControleurDomaine", "Nom d'hôte invalide, ex. dc1.contoso.local.");
        if (string.IsNullOrEmpty(Form.CompteId))
            ModelState.AddModelError("Form.CompteId", Comptes.Count == 0
                ? "Créez d'abord le compte d'accès dans « Comptes d'audit »."
                : "Choisissez le compte qui permet de lire ce domaine.");
        else if (compteId is null || !Comptes.ContainsKey(compteId))
            ModelState.AddModelError("Form.CompteId", "Compte inconnu.");
        if (!Form.AuditComptes && !Form.AuditOrdinateurs)
            ModelState.AddModelError("Form.AuditComptes", "Cochez au moins un type d'audit.");
        if (!ModelState.IsValid) return Page();
        // Nom court : complete par le domaine (DC1 -> DC1.contoso.local), seul nom resolu et utilisable par Kerberos.
        if (!Form.ControleurDomaine.Contains('.')) Form.ControleurDomaine = $"{Form.ControleurDomaine}.{Form.Nom}";

        var d = existant ?? new DomaineAD();
        d.Nom = Form.Nom;
        d.ControleurDomaine = Form.ControleurDomaine;
        d.CompteServiceId = compteId;
        d.AuditComptes = Form.AuditComptes;
        d.AuditOrdinateurs = Form.AuditOrdinateurs;
        d.Actif = Form.Actif;
        _db.Domaines.Upsert(d);
        _journal.Ecrire(existant is null ? "Domaine ajouté" : "Domaine modifié",
            $"{d.Nom} via {d.ControleurDomaine}, compte : {Comptes[compteId!]}, actif : {d.Actif}");

        // Verification immediate de l'acces avec le compte associe.
        var r = await Tester(d);
        if (r.Reussi) TempData["Succes"] = $"Domaine « {d.Nom} » enregistré. {r.Message}";
        else TempData["Erreur"] = $"Domaine « {d.Nom} » enregistré, mais l'accès n'est pas vérifié. {r.Message}";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostTesterAsync(string id)
    {
        if (Ids.Lire(id) is not { } oid || _db.Domaines.FindById(oid) is not { } d) return NotFound();
        var r = await Tester(d);
        TempData[r.Reussi ? "Succes" : "Erreur"] = $"{d.Nom} : {r.Message}";
        return RedirectToPage();
    }

    private async Task<TestAccesAD.Resultat> Tester(DomaineAD d)
    {
        var compte = d.CompteServiceId is { } cid ? _db.Comptes.FindById(cid) : null;
        var r = compte is null
            ? new TestAccesAD.Resultat(false, "aucun compte d'accès associé à ce domaine.")
            : await _test.TesterAsync(d, compte);
        d.DernierTestLe = DateTime.UtcNow;
        d.DernierTestReussi = r.Reussi;
        d.DernierTestMessage = r.Message;
        d.DernierTestNtlm = r.AvertissementNtlm is not null;
        d.DernierTestNtlmDetail = r.AvertissementNtlm ?? "";
        if (r.AvertissementNtlm is not null) TempData["Avertissement"] = $"{d.Nom} : {r.AvertissementNtlm}";
        _db.Domaines.Update(d);
        _journal.Ecrire("Test d'accès AD", $"{d.Nom} : {(r.Reussi ? "réussi" : "échec")} - {r.Message}");
        return r;
    }

    public IActionResult OnPostSupprimer(string id)
    {
        if (Ids.Lire(id) is not { } oid || _db.Domaines.FindById(oid) is not { } d) return NotFound();
        _db.Domaines.Delete(oid);
        _journal.Ecrire("Domaine supprimé", d.Nom);
        TempData["Succes"] = $"Domaine « {d.Nom} » supprimé.";
        return RedirectToPage();
    }
}
