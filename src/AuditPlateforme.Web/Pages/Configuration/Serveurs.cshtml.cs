using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

public class ServeursModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Journal _journal;
    private readonly TestAccesServeur _test;
    private readonly AuditPlateforme.Web.Services.Audit.AgentsNtfs _agents;
    private readonly CertificatHttps _cert;
    public ServeursModel(BaseDonnees db, Journal journal, TestAccesServeur test, AuditPlateforme.Web.Services.Audit.AgentsNtfs agents, CertificatHttps cert)
    { _db = db; _journal = journal; _test = test; _agents = agents; _cert = cert; }

    public string? ScriptAgent { get; private set; }
    public string AdresseSite => _db.LireParametres().AdresseSite;
    public ServeurFichiers? ServeurAgent { get; private set; }
    public IReadOnlyList<(string Fichier, string Sha256)> Empreintes => AuditPlateforme.Web.Services.Audit.AgentsNtfs.Empreintes();
    public string HeureParDefaut => AuditPlateforme.Web.Services.Audit.AgentsNtfs.HeureScan(new ServeurFichiers(), _db.LireParametres()).ToString(@"hh\:mm");

    public class Formulaire
    {
        public string? Id { get; set; }
        public string Nom { get; set; } = "";
        public string? Chemins { get; set; }
        public string? DomaineConforme { get; set; }
        public string? DomainesToleres { get; set; }
        public string? CompteId { get; set; }
        public bool Actif { get; set; } = true;
        public bool PartagesAuto { get; set; }
        public string? Exclusions { get; set; }
        public string? HeureScan { get; set; }
    }

    [BindProperty] public Formulaire Form { get; set; } = new();
    public List<ServeurFichiers> Serveurs { get; private set; } = new();
    public Dictionary<LiteDB.ObjectId, string> Comptes { get; private set; } = new();
    public bool Edition => !string.IsNullOrEmpty(Form.Id);

    private void Charger()
    {
        Serveurs = _db.Serveurs.FindAll().OrderBy(s => s.Nom).ToList();
        Comptes = _db.Comptes.FindAll().OrderBy(c => c.Libelle).ToDictionary(c => c.Id, c => c.Libelle);
    }

    public IActionResult OnGet(string? id)
    {
        Charger();
        if (Ids.Lire(id) is { } oid)
        {
            var s = _db.Serveurs.FindById(oid);
            if (s is null) return NotFound();
            Form = new Formulaire
            {
                Id = id, Nom = s.Nom, Chemins = string.Join("\n", s.Chemins), DomaineConforme = s.DomaineConforme,
                DomainesToleres = string.Join("\n", s.DomainesToleres), CompteId = s.CompteServiceId?.ToString(), Actif = s.Actif,
                PartagesAuto = s.PartagesAuto, Exclusions = string.Join("\n", s.Exclusions), HeureScan = s.HeureScan,
            };
        }
        return Page();
    }

    public async Task<IActionResult> OnPostEnregistrerAsync()
    {
        Charger();
        Form.Nom = Form.Nom?.Trim() ?? "";
        Form.DomaineConforme = Form.DomaineConforme?.Trim().ToLowerInvariant() ?? "";
        // Les chemins peuvent contenir des virgules : on ne decoupe que sur les retours a la ligne.
        var chemins = (Form.Chemins ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var toleres = Valider.Liste(Form.DomainesToleres);
        var exclusions = (Form.Exclusions ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        Form.HeureScan = Form.HeureScan?.Trim() ?? "";
        var oid = Ids.Lire(Form.Id);
        var existant = oid is null ? null : _db.Serveurs.FindById(oid);
        if (Form.Id is not null && existant is null) return NotFound();
        var compteId = Ids.Lire(Form.CompteId);

        if (!Valider.Hote(Form.Nom)) ModelState.AddModelError("Form.Nom", "Nom d'hôte attendu, ex. srv-fichiers1.");
        else if (Serveurs.Any(s => s.Nom.Equals(Form.Nom, StringComparison.OrdinalIgnoreCase) && s.Id != oid))
            ModelState.AddModelError("Form.Nom", "Ce serveur existe déjà.");
        if (Form.PartagesAuto && !string.IsNullOrEmpty(Form.CompteId))
            ModelState.AddModelError("Form.PartagesAuto", "Les partages automatiques nécessitent l'agent local (aucun compte d'accès réseau).");
        if (Form.PartagesAuto) { /* chemins ignores : les partages du serveur sont relus a chaque scan */ }
        else if (chemins.Count == 0) ModelState.AddModelError("Form.Chemins", "Indiquez au moins un chemin.");
        else if (chemins.Count > 50) ModelState.AddModelError("Form.Chemins", "50 chemins maximum.");
        else if (chemins.FirstOrDefault(c => !Valider.Chemin(c)) is { } mauvais)
            ModelState.AddModelError("Form.Chemins", $"Chemin invalide : « {mauvais} ». Attendu : \\\\serveur\\partage ou D:\\dossier.");
        if (exclusions.Count > 50) ModelState.AddModelError("Form.Exclusions", "50 exclusions maximum.");
        else if (exclusions.FirstOrDefault(x => !(Valider.Chemin(x) || System.Text.RegularExpressions.Regex.IsMatch(x, @"^[^\\/:*?""<>|\x00-\x1F]{1,80}$"))) is { } mauvaiseExcl)
            ModelState.AddModelError("Form.Exclusions", $"Exclusion invalide : « {mauvaiseExcl} ». Attendu : nom de partage, \\\\serveur\\partage\\dossier ou D:\\dossier.");
        if (Form.HeureScan.Length > 0 && !Valider.Heure(Form.HeureScan))
            ModelState.AddModelError("Form.HeureScan", "Heure attendue au format HH:mm, ex. 01:00.");
        if (!Valider.Fqdn(Form.DomaineConforme)) ModelState.AddModelError("Form.DomaineConforme", "Nom DNS complet attendu, ex. contoso.local.");
        if (toleres.FirstOrDefault(t => !Valider.Hote(t)) is { } mauvaisDom)
            ModelState.AddModelError("Form.DomainesToleres", $"Nom de domaine invalide : « {mauvaisDom} ».");
        // Compte facultatif : sans compte, le serveur est audite par l'agent local (recommande).
        if (!string.IsNullOrEmpty(Form.CompteId) && (compteId is null || !Comptes.ContainsKey(compteId)))
            ModelState.AddModelError("Form.CompteId", "Compte inconnu.");
        if (!ModelState.IsValid) return Page();

        var s = existant ?? new ServeurFichiers();
        s.Nom = Form.Nom;
        if (!Form.PartagesAuto || chemins.Count > 0) s.Chemins = chemins;
        s.PartagesAuto = Form.PartagesAuto;
        s.Exclusions = exclusions;
        s.HeureScan = Form.HeureScan;
        s.DomaineConforme = Form.DomaineConforme;
        s.DomainesToleres = toleres;
        s.CompteServiceId = compteId;
        s.Actif = Form.Actif;
        _db.Serveurs.Upsert(s);

        _journal.Ecrire(existant is null ? "Serveur de fichiers ajouté" : "Serveur de fichiers modifié",
            $"{s.Nom} : {(s.PartagesAuto ? "partages automatiques" : string.Join(" ; ", s.Chemins))}{(s.Exclusions.Count > 0 ? ", exclusions : " + string.Join(" ; ", s.Exclusions) : "")}, scan quotidien : {(s.HeureScan.Length > 0 ? s.HeureScan : "par défaut")}, compte : {(compteId is null ? "aucun (agent local)" : Comptes[compteId])}, actif : {s.Actif}");

        if (compteId is null)
        {
            TempData["Succes"] = s.AgentActif && s.AgentVersion is not null
                ? $"Serveur « {s.Nom} » enregistré. L'agent appliquera la nouvelle configuration à son prochain scan."
                : $"Serveur « {s.Nom} » enregistré. Générez maintenant le script de l'agent local.";
            return RedirectToPage();
        }
        var r = await Tester(s);
        if (r.Reussi) TempData["Succes"] = $"Serveur « {s.Nom} » enregistré. {r.Message}";
        else TempData["Erreur"] = $"Serveur « {s.Nom} » enregistré, mais l'accès n'est pas vérifié. {r.Message}";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostTesterAsync(string id)
    {
        if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } s) return NotFound();
        var r = await Tester(s);
        TempData[r.Reussi ? "Succes" : "Erreur"] = $"{s.Nom} : {r.Message}";
        return RedirectToPage();
    }

    private async Task<TestAccesAD.Resultat> Tester(ServeurFichiers s)
    {
        var compte = s.CompteServiceId is { } cid ? _db.Comptes.FindById(cid) : null;
        var r = compte is null
            ? new TestAccesAD.Resultat(false, "aucun compte d'accès associé à ce serveur.")
            : await _test.TesterAsync(s, compte);
        s.DernierTestLe = DateTime.UtcNow;
        s.DernierTestReussi = r.Reussi;
        s.DernierTestMessage = r.Message;
        _db.Serveurs.Update(s);
        _journal.Ecrire("Test d'accès serveur", $"{s.Nom} : {(r.Reussi ? "réussi" : "échec")} - {r.Message}");
        return r;
    }

    public async Task<IActionResult> OnPostAgentAsync(string id)
    {
        Charger();
        if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } s) return NotFound();
        var p = _db.LireParametres();
        if (string.IsNullOrEmpty(p.AdresseSite))
        {
            TempData["Erreur"] = "Renseignez d'abord l'adresse du site (Paramètres) : l'agent l'utilise pour joindre la plateforme.";
            return RedirectToPage();
        }
        // L'agent exige un certificat valide pour un nom DNS : pas d'adresse IP, pas de certificat auto-signe.
        var (hote, port) = CertificatHttps.Cible(p, Request);
        if (System.Net.IPAddress.TryParse(hote.Trim('[', ']'), out _))
        {
            TempData["Erreur"] = "L'adresse du site est une adresse IP : l'agent exige un nom DNS couvert par le certificat. Renseignez un nom DNS dans Paramètres.";
            return RedirectToPage();
        }
        var presente = await _cert.SonderAsync(hote, port);
        if (presente is not null && (presente.AutoSigne || !CouvreNom(presente.Noms, hote)))
        {
            TempData["Erreur"] = $"Le certificat du site ne convient pas à l'agent ({(presente.AutoSigne ? "certificat auto-signé" : "nom absent du certificat")}) : obtenez un certificat de la PKI du domaine pour « {hote} » (menu Certificat HTTPS), puis générez le script.";
            return RedirectToPage();
        }
        var code = _agents.NouveauCode(s);
        ScriptAgent = _agents.Script(s, code, "https://" + p.AdresseSite);
        ServeurAgent = s;
        _journal.Ecrire("Script d'agent généré", $"{s.Nom}, code valable jusqu'au {s.InscriptionExpire?.ToLocalTime():dd/MM/yyyy HH:mm}");
        return Page();
    }

    /// <summary>Nom couvert par le certificat (correspondance exacte ou joker d'un seul niveau, comme le fait Windows).</summary>
    private static bool CouvreNom(IReadOnlyList<string> noms, string hote) => noms.Any(n =>
        string.Equals(n, hote, StringComparison.OrdinalIgnoreCase)
        || (n.StartsWith("*.", StringComparison.Ordinal) && hote.IndexOf('.') is > 0 and var i && string.Equals(n[1..], hote[i..], StringComparison.OrdinalIgnoreCase)));

    public IActionResult OnPostRevoquer(string id)
    {
        if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } s) return NotFound();
        _agents.Revoquer(s);
        _journal.Ecrire("Agent révoqué", s.Nom);
        TempData["Succes"] = $"Agent de « {s.Nom} » révoqué : ses envois sont refusés. Supprimez aussi la tâche et le compte sur le serveur (commandes ci-dessous).";
        return RedirectToPage();
    }

    public IActionResult OnPostSupprimer(string id)
    {
        if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } s) return NotFound();
        _db.Serveurs.Delete(oid);
        _journal.Ecrire("Serveur de fichiers supprimé", s.Nom);
        TempData["Succes"] = $"Serveur « {s.Nom} » supprimé.";
        return RedirectToPage();
    }
}
