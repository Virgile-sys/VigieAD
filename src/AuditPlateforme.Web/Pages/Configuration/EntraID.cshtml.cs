using System.Text.RegularExpressions;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

/// <summary>Audit des comptes Microsoft Entra ID : application d'audit dediee (lecture seule) et options.</summary>
public partial class EntraIDModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly InscriptionAuditEntra _inscription;
    private readonly CollecteEntra _collecte;
    private readonly CertificatClient _certificats;
    private readonly Journal _journal;
    private readonly ILogger<EntraIDModel> _log;

    public EntraIDModel(BaseDonnees db, InscriptionAuditEntra inscription, CollecteEntra collecte, CertificatClient certificats, Journal journal, ILogger<EntraIDModel> log)
    { _db = db; _inscription = inscription; _collecte = collecte; _certificats = certificats; _journal = journal; _log = log; }

    public Parametres P { get; private set; } = new();
    public InscriptionAuditEntra.EtatDemande? Demande { get; private set; }
    public bool Configure => P.AuditEntraClientId != "" && P.AuditEntraCertificatProtege is not null;
    public bool Local => Valider.EstLocal(HttpContext);
    public bool MiseAJour => _inscription.MiseAJour;
    public List<string> Avertissements { get; private set; } = new();
    public Mesure? DerniereMesure { get; private set; }
    [BindProperty] public string ComptesUrgence { get; set; } = "";

    public const string MessageServeur = "Opération réservée au serveur : ouvrez https://localhost/ dans un navigateur sur le serveur VigieAD (ce navigateur doit pouvoir joindre login.microsoftonline.com).";

    [GeneratedRegex(@"^[A-Za-z0-9._%+'#-]{1,64}@[A-Za-z0-9.-]{1,253}$")]
    private static partial Regex RegexUpn();

    private IActionResult Afficher()
    {
        P = _db.LireParametres();
        Demande ??= _inscription.Etat();
        if (ComptesUrgence == "") ComptesUrgence = string.Join("\n", P.AuditEntraComptesUrgence);
        if (Configure)
            DerniereMesure = _db.Mesures.Find(m => m.Categorie == Categories.EntraID).OrderByDescending(m => m.Jour).FirstOrDefault();
        return Page();
    }

    public IActionResult OnGet() => Afficher();

    public IActionResult OnPostDemarrer()
    {
        if (!Local) { TempData["Erreur"] = MessageServeur; return RedirectToPage(); }
        if (Configure) { TempData["Erreur"] = "Une application d'audit est déjà configurée : oubliez-la d'abord."; return RedirectToPage(); }
        try { Demande = _inscription.Demarrer(RetourLocalMicrosoft.PageRetour(Request, "/Configuration/EntraID")); }
        catch (System.Net.Sockets.SocketException e)
        {
            _log.LogWarning(e, Traducteur.Log("Ecoute locale du retour Microsoft impossible"));
            TempData["Erreur"] = "Impossible de préparer le retour de connexion sur ce serveur (écoute locale refusée). Réessayez.";
            return RedirectToPage();
        }
        _journal.Ecrire("Connexion Microsoft demandée", "création de l'application d'audit Entra ID");
        return Redirect(Demande.UrlAutorisation);
    }

    public IActionResult OnPostDemarrerMaj()
    {
        if (!Local) { TempData["Erreur"] = MessageServeur; return RedirectToPage(); }
        if (!Configure) return RedirectToPage();
        try { Demande = _inscription.Demarrer(RetourLocalMicrosoft.PageRetour(Request, "/Configuration/EntraID"), miseAJour: true); }
        catch (System.Net.Sockets.SocketException e)
        {
            _log.LogWarning(e, Traducteur.Log("Ecoute locale du retour Microsoft impossible"));
            TempData["Erreur"] = "Impossible de préparer le retour de connexion sur ce serveur (écoute locale refusée). Réessayez.";
            return RedirectToPage();
        }
        _journal.Ecrire("Connexion Microsoft demandée", "mise à jour des autorisations de l'application d'audit Entra ID");
        return Redirect(Demande.UrlAutorisation);
    }

    public async Task<IActionResult> OnPostTerminerMajAsync(CancellationToken ct)
    {
        if (!Local) { TempData["Erreur"] = MessageServeur; return RedirectToPage(); }
        var p = _db.LireParametres();
        if (p.AuditEntraClientId == "") return RedirectToPage();
        try
        {
            var r = await _inscription.TerminerMiseAJourAsync(p.AuditEntraClientId, ct);
            if (r is null)
            {
                TempData["Info"] = "La connexion Microsoft n'est pas encore terminée : terminez-la sur la page Microsoft, puis cliquez à nouveau sur « Continuer ».";
                return RedirectToPage();
            }
            _journal.Ecrire("Autorisations de l'application d'audit Entra ID mises à jour", r.Value.Ajoutes.Count == 0 ? "aucune autorisation manquante" : "ajoutées : " + string.Join(", ", r.Value.Ajoutes));
            TempData["Succes"] = r.Value.Ajoutes.Count == 0
                ? "L'application d'audit avait déjà toutes les autorisations attendues."
                : $"Autorisations ajoutées : « {string.Join(", ", r.Value.Ajoutes)} ». Elles s'appliquent dans quelques minutes et seront utilisées au prochain audit.";
            if (r.Value.Avertissements.Count > 0) TempData["Erreur"] = string.Join(" ", r.Value.Avertissements);
        }
        catch (Exception e) when (e is EnregistrementEntra.EchecInscription or EnregistrementEntra.EchecGraph or HttpRequestException or TaskCanceledException)
        {
            _log.LogWarning(e, Traducteur.Log("Mise a jour des autorisations de l'application d'audit Entra ID en echec"));
            _inscription.Annuler();
            TempData["Erreur"] = "La mise à jour des autorisations a échoué. Détail : " + e.Message;
        }
        return RedirectToPage();
    }

    public IActionResult OnPostAnnuler() { _inscription.Annuler(); return RedirectToPage(); }

    public async Task<IActionResult> OnPostTerminerAsync(CancellationToken ct)
    {
        if (!Local) { TempData["Erreur"] = MessageServeur; return RedirectToPage(); }
        string? pfx = null;
        DateTime? expiration = null;
        try
        {
            var r = await _inscription.TerminerAsync(() =>
            {
                var (cert, protege) = _certificats.Generer("Audit Entra ID");
                pfx = protege;
                expiration = cert.NotAfter.ToUniversalTime();
                return cert;
            }, ct);
            if (r is null)
            {
                TempData["Info"] = "La connexion Microsoft n'est pas encore terminée : terminez-la sur la page Microsoft, puis cliquez à nouveau sur « Continuer ».";
                return RedirectToPage();
            }
            var p = _db.LireParametres();
            p.AuditEntraTenantId = r.TenantId;
            p.AuditEntraClientId = r.ClientId;
            p.AuditEntraApplicationObjetId = r.ApplicationObjetId;
            p.AuditEntraNom = r.Nom;
            p.AuditEntraCertificatProtege = pfx;
            p.AuditEntraCertificatExpiration = expiration;
            p.AuditEntraConnexionsDisponibles = null;
            p.AuditEntraMfaDisponible = null;
            p.AuditEntraLicencesDisponibles = p.AuditEntraTypesBoiteDisponibles = null;
            p.AuditEntraActif = true;
            _db.EnregistrerParametres(p);
            _journal.Ecrire("Application d'audit Entra ID créée",
                $"Par {r.Administrateur} : locataire {r.Nom}, application {r.ClientId}, certificat jusqu'au {expiration:dd/MM/yyyy}");
            TempData["Succes"] = $"Application « {InscriptionAuditEntra.NomApplication} » créée dans le locataire « {r.Nom} ». L'audit Entra ID est activé : il s'exécutera avec l'audit quotidien. Les droits peuvent mettre quelques minutes à s'appliquer avant le premier test.";
            if (r.Avertissements.Count > 0) TempData["Erreur"] = string.Join(" ", r.Avertissements);
        }
        catch (Exception e) when (e is EnregistrementEntra.EchecInscription or EnregistrementEntra.EchecGraph or HttpRequestException or TaskCanceledException)
        {
            _log.LogWarning(e, Traducteur.Log("Creation de l'application d'audit Entra ID en echec"));
            _inscription.Annuler();
            TempData["Erreur"] = "La création de l'application d'audit a échoué, rien n'a été conservé dans Entra ID. Détail : " + e.Message;
        }
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostTesterAsync(CancellationToken ct)
    {
        var p = _db.LireParametres();
        if (p.AuditEntraClientId == "") return RedirectToPage();
        try
        {
            await _collecte.TesterAsync(p, ct);
            TempData["Succes"] = "Accès à Microsoft Graph vérifié : l'application d'audit lit bien les comptes.";
        }
        catch (Exception e) when (e is CollecteEntra.EchecEntra or HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
        {
            TempData["Erreur"] = "Test d'accès en échec : " + CollecteEntra.Diagnostic(e);
        }
        return RedirectToPage();
    }

    public IActionResult OnPostActiver(bool actif)
    {
        var p = _db.LireParametres();
        if (p.AuditEntraClientId == "") return RedirectToPage();
        p.AuditEntraActif = actif;
        _db.EnregistrerParametres(p);
        _journal.Ecrire(actif ? "Audit Entra ID activé" : "Audit Entra ID désactivé", p.AuditEntraNom);
        TempData["Succes"] = actif ? "Audit Entra ID activé." : "Audit Entra ID désactivé : les données déjà collectées restent consultables.";
        return RedirectToPage();
    }

    public IActionResult OnPostUrgence()
    {
        var lignes = (ComptesUrgence ?? "").Split(new[] { '\n', '\r', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (lignes.Count > 20) { TempData["Erreur"] = "20 comptes d'urgence au maximum."; return RedirectToPage(); }
        var invalides = lignes.Where(l => !RegexUpn().IsMatch(l)).ToList();
        if (invalides.Count > 0) { TempData["Erreur"] = $"Adresse(s) invalide(s) : « {string.Join(", ", invalides.Take(3))} ». Saisissez un UPN par ligne (prenom.nom@contoso.onmicrosoft.com)."; return RedirectToPage(); }
        var p = _db.LireParametres();
        p.AuditEntraComptesUrgence = lignes;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Comptes d'urgence Entra ID modifiés", lignes.Count == 0 ? "aucun" : string.Join(", ", lignes));
        TempData["Succes"] = "Comptes d'urgence enregistrés : ils s'appliqueront au prochain audit.";
        return RedirectToPage();
    }

    public IActionResult OnPostOublier()
    {
        var p = _db.LireParametres();
        if (p.AuditEntraClientId == "") return RedirectToPage();
        var ancien = p.AuditEntraClientId;
        p.AuditEntraActif = false;
        p.AuditEntraTenantId = p.AuditEntraClientId = p.AuditEntraApplicationObjetId = "";
        p.AuditEntraCertificatProtege = null;
        p.AuditEntraCertificatExpiration = null;
        p.AuditEntraConnexionsDisponibles = p.AuditEntraMfaDisponible = p.AuditEntraLicencesDisponibles = p.AuditEntraTypesBoiteDisponibles = null;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Application d'audit Entra ID oubliée", $"application {ancien} (à supprimer dans Entra ID)");
        TempData["Succes"] = $"Application oubliée par VigieAD. Supprimez-la aussi dans Entra ID > Inscriptions d'applications > « {InscriptionAuditEntra.NomApplication} » (identifiant {ancien}) : elle garde ses droits de lecture tant qu'elle existe.";
        return RedirectToPage();
    }
}
