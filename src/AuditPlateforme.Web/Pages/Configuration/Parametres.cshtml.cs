using System.ComponentModel.DataAnnotations;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

/// <summary>
/// Parametres : general et planification, puis connexion Microsoft (Entra ID) : etat, inscription automatique,
/// saisie manuelle, deconnexion. Chaque bloc a ses propres boutons. Administrateurs uniquement.
/// </summary>
public class ParametresModel : PageModel
{
    private readonly EtatPlateforme _etat;
    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly Journal _journal;
    private readonly ActivationEntra _activation;
    private readonly CheminsApplication _chemins;
    private readonly EnregistrementEntra _entra;
    private readonly CertificatClient _certificats;
    private readonly ILogger<ParametresModel> _log;
    private readonly GestionRoles _roles;
    private readonly Traducteur _t;
    private readonly CompteSecours _compte;

    public ParametresModel(EtatPlateforme etat, BaseDonnees db, ProtecteurSecrets secrets, Journal journal,
        ActivationEntra activation, CheminsApplication chemins, EnregistrementEntra entra, CertificatClient certificats,
        ILogger<ParametresModel> log, GestionRoles roles, Traducteur t, CompteSecours compte)
    {
        _roles = roles; _t = t; _compte = compte;
        _etat = etat; _db = db; _secrets = secrets; _journal = journal; _activation = activation; _chemins = chemins;
        _entra = entra; _certificats = certificats; _log = log;
    }

    public class FormulaireGeneral
    {
        public string NomOrganisation { get; set; } = "";
        public string HeureAudit { get; set; } = "02:00";
        public string? AdresseSite { get; set; }
    }

    [BindProperty] public FormulaireGeneral General { get; set; } = new();
    public bool AdresseNonDeclaree { get; private set; }

    // ---------- Mode automatique
    [BindProperty] public string? AutoNomOrganisation { get; set; }
    [BindProperty] public string? AutoAdresse { get; set; }
    public EnregistrementEntra.EtatDemande? Demande { get; private set; }
    public string? MessageAuto { get; private set; }
    public bool MessageAutoInfo { get; private set; }
    public List<string> Avertissements { get; private set; } = new();
    public EnregistrementEntra.Resultat? ResultatAuto { get; private set; }

    public class Formulaire
    {
        [Required(ErrorMessage = "Indiquez le nom de l'organisation.")]
        [StringLength(64)]
        public string NomOrganisation { get; set; } = "";
        public string TenantId { get; set; } = "";
        public string ClientId { get; set; } = "";
        public string? ClientSecret { get; set; }
        public string? GroupeAutoriseId { get; set; }
    }

    [BindProperty] public Formulaire Form { get; set; } = new();
    public bool SecretExistant { get; private set; }
    public bool Termine { get; private set; }
    public bool Connecte => _etat.EntraActif;
    public DateTime? CertificatExpiration { get; private set; }
    public bool RolesActifs { get; private set; }
    public string UriRedirection => $"{Request.Scheme}://{Request.Host}/signin-oidc";
    public string UriDeconnexion => $"{Request.Scheme}://{Request.Host}/signout-callback-oidc";

    private bool Autorise => true;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        ChargerRoles();
        if (Session.Active && !string.IsNullOrWhiteSpace(Recherche))
        {
            var r = Recherche.Trim();
            if (r.Length is < 2 or > 64) TempData["Erreur"] = _t["Saisissez entre 2 et 64 caractères."];
            else
            {
                await Executer(async () => Resultats = await _roles.ChercherGroupesAsync(Moi, r, ct));
                if (Resultats.Count == 0 && TempData["Erreur"] is null) ViewData["Info"] = _t["Aucun groupe de sécurité trouvé."];
            }
        }
        return Afficher();
    }

    /// <summary>Complete l'affichage de toute la page (chaque bloc), quel que soit le formulaire envoye.</summary>
    private IActionResult Afficher(bool garderGeneral = false)
    {
        var p = _db.LireParametres();
        if (!garderGeneral)
            General = new FormulaireGeneral { NomOrganisation = p.NomOrganisation, HeureAudit = p.HeureAudit, AdresseSite = p.AdresseSite };
        AdresseNonDeclaree = _etat.EntraActif && p.AdresseSite != "" && p.AdresseSite != p.AdresseDeclareeEntra;
        Demande ??= _entra.Etat();
        if (string.IsNullOrEmpty(AutoAdresse)) AutoAdresse = p.AdresseSite != "" ? p.AdresseSite : AdresseProposee();
        if (string.IsNullOrEmpty(AutoNomOrganisation)) AutoNomOrganisation = p.NomOrganisation;
        if (string.IsNullOrEmpty(Form.TenantId) && string.IsNullOrEmpty(Form.ClientId))
            Form = new Formulaire { NomOrganisation = p.NomOrganisation, TenantId = p.EntraTenantId, ClientId = p.EntraClientId, GroupeAutoriseId = p.GroupeAutoriseId };
        else if (string.IsNullOrEmpty(Form.NomOrganisation)) Form.NomOrganisation = p.NomOrganisation;
        SecretExistant = p.EntraClientSecretProtege is not null || p.EntraCertificatProtege is not null;
        CertificatExpiration = p.EntraCertificatProtege is null ? null : p.EntraCertificatExpiration;
        RolesActifs = p.RolesActifs;
        ChargerRoles();
        SecoursModifie = p.AdminSecoursModifie;
        return Page();
    }

    public IActionResult OnPostGeneral()
    {
        var p = _db.LireParametres();
        General.NomOrganisation = General.NomOrganisation?.Trim() ?? "";
        if (!Valider.Libelle(General.NomOrganisation)) ModelState.AddModelError("General.NomOrganisation", "Nom invalide.");
        if (!Valider.Heure(General.HeureAudit)) ModelState.AddModelError("General.HeureAudit", "Format HH:mm attendu.");
        General.AdresseSite = General.AdresseSite?.Trim().ToLowerInvariant() ?? "";
        if (General.AdresseSite != "" && (!Valider.Hote(General.AdresseSite.Split(':')[0])
            || (General.AdresseSite.Contains(':') && !int.TryParse(General.AdresseSite.Split(':')[1], out _))))
            ModelState.AddModelError("General.AdresseSite", "Nom DNS attendu, ex. audit.mondomaine.local (éventuellement :port).");
        foreach (var k in ModelState.Keys.Where(k => !k.StartsWith("General.")).ToList()) ModelState.Remove(k);
        if (!ModelState.IsValid) return Afficher(garderGeneral: true);

        p.NomOrganisation = General.NomOrganisation;
        p.HeureAudit = General.HeureAudit;
        p.AdresseSite = General.AdresseSite;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Paramètres généraux modifiés", $"Organisation {p.NomOrganisation}, audit à {p.HeureAudit}");
        TempData["Succes"] = "Paramètres enregistrés.";
        return RedirectToPage();
    }

    /// <summary>
    /// Retire la connexion Microsoft de la plateforme (l'application reste dans Entra ID, a supprimer la-bas si besoin).
    /// Les sessions Microsoft en cours sont refusees des la requete suivante (voir OnValidatePrincipal).
    /// </summary>
    public IActionResult OnPostDeconnecter()
    {
        var p = _db.LireParametres();
        var ancien = p.EntraClientId;
        p.EntraTenantId = ""; p.EntraClientId = "";
        p.EntraClientSecretProtege = null; p.EntraCertificatProtege = null; p.EntraCertificatExpiration = null;
        p.EntraApplicationObjetId = null; p.EntraServicePrincipalId = null;
        p.GroupeAutoriseId = null; p.RolesActifs = false; p.RoleLecteurId = null; p.RoleAdministrateurId = null;
        p.AdresseDeclareeEntra = "";
        p.ConfigurationInitialeTerminee = false;
        _db.EnregistrerParametres(p);
        _activation.Appliquer();
        _journal.Ecrire("Connexion Microsoft déconnectée", $"Application {ancien} retirée de la plateforme");
        TempData["Succes"] = "Connexion Microsoft retirée. L'application existe toujours dans Entra ID : supprimez-la dans Inscriptions d'applications si vous ne la réutilisez pas.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostDemarrerAutoAsync(CancellationToken ct)
    {
        if (!Autorise) return NotFound();
        ChargerFormulaireManuel();
        // Seuls les champs du mode automatique comptent ici (le formulaire manuel n'est pas envoye).
        foreach (var k in ModelState.Keys.Where(k => !k.StartsWith("Auto")).ToList()) ModelState.Remove(k);
        AutoNomOrganisation = AutoNomOrganisation?.Trim() ?? "";
        AutoAdresse = AutoAdresse?.Trim().ToLowerInvariant() ?? "";
        if (!Valider.Libelle(AutoNomOrganisation))
            ModelState.AddModelError(nameof(AutoNomOrganisation), "Lettres, chiffres, espaces et . _ ' ( ) - uniquement.");
        var hote = AutoAdresse.Split(':')[0];
        if (AutoAdresse != "" && !Valider.Hote(hote) || (AutoAdresse.Contains(':') && !int.TryParse(AutoAdresse.Split(':')[1], out _)))
            ModelState.AddModelError(nameof(AutoAdresse), "Nom DNS attendu, ex. audit.mondomaine.local (éventuellement :port).");
        if (!ModelState.IsValid) return Afficher();

        // Adresse utilisee par les collegues + adresse courante (si differente) pour l'assistant.
        // Adresse facultative : elle peut etre reglee plus tard (menu Parametres).
        var courante = Request.Host.Value!.ToLowerInvariant();
        var uris = new List<string>();
        if (AutoAdresse != "") uris.Add($"https://{AutoAdresse}/signin-oidc");
        if (!uris.Contains($"https://{courante}/signin-oidc")) uris.Add($"https://{courante}/signin-oidc");
        try
        {
            Demande = await _entra.DemarrerAsync(AutoNomOrganisation, uris,
                $"https://{(AutoAdresse != "" ? AutoAdresse : courante)}/signout-callback-oidc", AutoAdresse, ct);
        }
        catch (Exception e) when (e is EnregistrementEntra.EchecInscription or HttpRequestException or TaskCanceledException)
        {
            _log.LogWarning(e, "Demarrage de l'inscription automatique impossible");
            MessageAuto = e is EnregistrementEntra.EchecInscription
                ? e.Message
                : "Le serveur ne parvient pas à joindre login.microsoftonline.com. Vérifiez l'accès Internet (proxy, pare-feu).";
        }
        return Afficher();
    }

    public async Task<IActionResult> OnPostTerminerAutoAsync(CancellationToken ct)
    {
        if (!Autorise) return NotFound();
        ChargerFormulaireManuel();
        string? pfxProtege = null;
        DateTime? expiration = null;
        var adresseChoisie = _entra.Etat()?.Adresse ?? "";
        try
        {
            var resultat = await _entra.TerminerAsync(() =>
            {
                var (cert, protege) = _certificats.Generer(_entra.Etat()?.NomOrganisation ?? "");
                pfxProtege = protege;
                expiration = cert.NotAfter.ToUniversalTime();
                return cert;
            }, ct);
            if (resultat is null)
            {
                Demande = _entra.Etat();
                MessageAutoInfo = true;
                MessageAuto = "Microsoft n'a pas encore reçu votre connexion. Terminez-la sur la page Microsoft, puis cliquez à nouveau sur « Continuer ».";
                return Afficher();
            }

            var p = _db.LireParametres();
            p.NomOrganisation = string.IsNullOrEmpty(p.NomOrganisation) ? AutoNomOrganisationDepuis(resultat) : p.NomOrganisation;
            p.EntraTenantId = resultat.TenantId;
            p.EntraClientId = resultat.ClientId;
            p.EntraApplicationObjetId = resultat.ApplicationObjetId;
            p.EntraServicePrincipalId = resultat.ServicePrincipalId;
            p.RoleAdministrateurId = resultat.RoleAdministrateurId;
            p.RoleLecteurId = resultat.RoleLecteurId;
            p.RolesActifs = true;
            if (adresseChoisie != "") p.AdresseSite = adresseChoisie;
            p.AdresseDeclareeEntra = adresseChoisie != "" ? adresseChoisie : p.AdresseDeclareeEntra;
            p.EntraCertificatProtege = pfxProtege;
            p.EntraCertificatExpiration = expiration;
            p.EntraClientSecretProtege = null;
            p.GroupeAutoriseId = resultat.GroupeId;
            p.ConfigurationInitialeTerminee = true;
            _db.EnregistrerParametres(p);

            _journal.Ecrire("Inscription Entra ID automatique",
                $"Par {resultat.Administrateur} : application {resultat.ClientId}, groupe « {resultat.GroupeNom} » ({resultat.GroupeId}), certificat jusqu'au {expiration:dd/MM/yyyy}");
            ResultatAuto = resultat;
            Avertissements = resultat.Avertissements;
            _activation.Appliquer();
            Termine = true;
        }
        catch (Exception e) when (e is EnregistrementEntra.EchecInscription or EnregistrementEntra.EchecGraph or HttpRequestException or TaskCanceledException)
        {
            _log.LogWarning(e, "Inscription automatique en echec");
            _entra.Annuler();
            MessageAuto = "L'inscription automatique a échoué, rien n'a été conservé dans Entra ID. Détail : " + e.Message;
        }
        return Afficher();
    }

    public IActionResult OnPostAnnulerAuto()
    {
        if (!Autorise) return NotFound();
        _entra.Annuler();
        return RedirectToPage();
    }

    /// <summary>Nom DNS complet du serveur quand l'assistant est ouvert en localhost, sinon l'adresse utilisee.</summary>
    private string AdresseProposee()
    {
        var h = Request.Host.Host.ToLowerInvariant();
        if (h is not ("localhost" or "127.0.0.1" or "[::1]")) return Request.Host.Value!.ToLowerInvariant();
        try
        {
            var fqdn = System.Net.Dns.GetHostEntry(Environment.MachineName).HostName.ToLowerInvariant();
            var port = Request.Host.Port is int n && n != 443 ? ":" + n : "";
            return Valider.Hote(fqdn) ? fqdn + port : "";
        }
        catch (System.Net.Sockets.SocketException) { return ""; }
    }

    private string AutoNomOrganisationDepuis(EnregistrementEntra.Resultat _) => _entra.Etat()?.NomOrganisation ?? AutoNomOrganisation ?? "";

    private void ChargerFormulaireManuel()
    {
        var p = _db.LireParametres();
        SecretExistant = p.EntraClientSecretProtege is not null || p.EntraCertificatProtege is not null;
        if (string.IsNullOrEmpty(Form.NomOrganisation)) Form.NomOrganisation = p.NomOrganisation;
    }

    public IActionResult OnPostManuel()
    {
        if (!Autorise) return NotFound();
        var p = _db.LireParametres();
        SecretExistant = p.EntraClientSecretProtege is not null || p.EntraCertificatProtege is not null;
        AutoAdresse = AdresseProposee();

        foreach (var k in ModelState.Keys.Where(k => !k.StartsWith("Form.")).ToList()) ModelState.Remove(k);
        Form.TenantId = Form.TenantId?.Trim() ?? "";
        Form.ClientId = Form.ClientId?.Trim() ?? "";
        Form.GroupeAutoriseId = Form.GroupeAutoriseId?.Trim();
        if (!Valider.Libelle(Form.NomOrganisation))
            ModelState.AddModelError("Form.NomOrganisation", "Lettres, chiffres, espaces et . _ ' ( ) - uniquement.");
        if (!Valider.Guid(Form.TenantId))
            ModelState.AddModelError("Form.TenantId", "L'ID de locataire doit être un GUID (ex. 0f1e2d3c-...).");
        if (!Valider.Guid(Form.ClientId))
            ModelState.AddModelError("Form.ClientId", "L'ID d'application doit être un GUID.");
        if (string.IsNullOrWhiteSpace(Form.ClientSecret) && !SecretExistant)
            ModelState.AddModelError("Form.ClientSecret", "Le secret client est obligatoire.");
        // Sans groupe, tout compte du locataire pourrait entrer : le groupe autorise est obligatoire.
        if (string.IsNullOrEmpty(Form.GroupeAutoriseId))
            ModelState.AddModelError("Form.GroupeAutoriseId", "Le groupe autorisé est obligatoire : sans lui, tout compte du locataire pourrait entrer.");
        else if (!Valider.Guid(Form.GroupeAutoriseId))
            ModelState.AddModelError("Form.GroupeAutoriseId", "L'ID du groupe doit être un GUID (ID d'objet du groupe).");
        if (!ModelState.IsValid) return Afficher();

        p.NomOrganisation = Form.NomOrganisation.Trim();
        p.EntraTenantId = Form.TenantId;
        p.EntraClientId = Form.ClientId;
        if (!string.IsNullOrWhiteSpace(Form.ClientSecret))
        {
            p.EntraClientSecretProtege = _secrets.Proteger(Form.ClientSecret.Trim());
            p.EntraCertificatProtege = null;
            p.EntraCertificatExpiration = null;
        }
        p.GroupeAutoriseId = string.IsNullOrEmpty(Form.GroupeAutoriseId) ? null : Form.GroupeAutoriseId;
        p.ConfigurationInitialeTerminee = true;
        _db.EnregistrerParametres(p);


        _journal.Ecrire("Configuration initiale", $"Locataire {p.EntraTenantId}, application {p.EntraClientId}, groupe {(p.GroupeAutoriseId ?? "aucun")}");
        _activation.Appliquer();
        Termine = true;
        return Afficher();
    }

    // ---------- Roles (groupes Entra ID), via une session Microsoft temporaire de l'administrateur

    [BindProperty(SupportsGet = true)] public string? Recherche { get; set; }
    public GestionRoles.Etat Session { get; private set; } = new(false, false, null, null, null);
    public bool Occupe { get; private set; }
    public Parametres P { get; private set; } = new();
    public List<GestionRoles.Groupe> Resultats { get; private set; } = new();

    private string Moi => User.FindFirst("oid")?.Value ?? User.FindFirst("preferred_username")?.Value ?? "?";

    private void ChargerRoles()
    {
        P = _db.LireParametres();
        Session = _roles.EtatPour(Moi);
        Occupe = _roles.OccupeParAutre(Moi);
    }

    private async Task<bool> Executer(Func<Task> action)
    {
        try { await action(); return true; }
        catch (Exception e) when (e is EnregistrementEntra.EchecInscription or EnregistrementEntra.EchecGraph or HttpRequestException or TaskCanceledException)
        {
            _log.LogWarning(e, "Gestion des rôles");
            TempData["Erreur"] = _t["Microsoft a refusé l'opération : "] + e.Message;
            return false;
        }
    }

    public async Task<IActionResult> OnPostDeclarerAdresseAsync(CancellationToken ct)
    {
        if (await Executer(() => _roles.DeclarerAdresseAsync(Moi, ct)))
        {
            var a = _db.LireParametres().AdresseSite;
            _journal.Ecrire("Adresse du site déclarée dans Entra ID", a);
            TempData["Succes"] = $"Adresse « {a} » déclarée dans Entra ID.";
        }
        return RedirectToPage(null, null, "roles");
    }

    public async Task<IActionResult> OnPostConnecterAsync(CancellationToken ct)
    {
        await Executer(() => _roles.DemarrerAsync(Moi, ct));
        return RedirectToPage(null, null, "roles");
    }

    public async Task<IActionResult> OnPostVerifierAsync(CancellationToken ct)
    {
        var ok = false;
        if (await Executer(async () => ok = await _roles.TerminerConnexionAsync(Moi, ct)))
        {
            if (!ok) TempData["Erreur"] = _t["Connexion pas encore terminée : saisissez le code sur la page Microsoft, puis réessayez."];
            else
            {
                _journal.Ecrire("Session de gestion des rôles ouverte");
                await Executer(() => _roles.ListerAsync(Moi, ct));
            }
        }
        return RedirectToPage(null, null, "roles");
    }

    public async Task<IActionResult> OnPostFermerAsync(CancellationToken ct)
    {
        var avertissements = await _roles.FermerAsync(Moi, ct);
        _journal.Ecrire("Session de gestion des rôles fermée");
        if (avertissements.Count > 0) TempData["Erreur"] = string.Join(" ", avertissements.Select(a => _t[a]));
        else TempData["Succes"] = _t["Session fermée : les droits temporaires ont été retirés."];
        return RedirectToPage(null, null, "roles");
    }

    public async Task<IActionResult> OnPostActiverRolesAsync(CancellationToken ct)
    {
        var n = 0;
        if (await Executer(async () => n = await _roles.ActiverAsync(Moi, ct)))
        {
            _journal.Ecrire("Rôles activés", $"{n} affectation(s) existante(s) converties en Administrateur");
            TempData["Succes"] = _t.F("Rôles activés. {0} affectation(s) existante(s) ont reçu le rôle Administrateur. Chacun doit se reconnecter pour que son rôle s'applique.", n);
        }
        return RedirectToPage(null, null, "roles");
    }

    public async Task<IActionResult> OnPostAffecterAsync(string groupeId, string groupeNom, string role, CancellationToken ct)
    {
        if (!Valider.Guid(groupeId) || role is not (RolesPlateforme.Administrateur or RolesPlateforme.Lecteur)) return BadRequest();
        if (await Executer(() => _roles.AffecterAsync(Moi, groupeId, role, ct)))
        {
            _journal.Ecrire("Rôle affecté", $"{groupeNom} ({groupeId}) : {role}");
            TempData["Succes"] = _t.F("Le groupe « {0} » a le rôle {1}.", groupeNom, _t[role]);
        }
        return RedirectToPage(null, null, "roles");
    }

    public async Task<IActionResult> OnPostRetirerAsync(string affectationId, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(affectationId) || affectationId.Length > 100) return BadRequest();
        AffectationRole? a = null;
        if (await Executer(async () => a = await _roles.RetirerAsync(Moi, affectationId, ct)))
        {
            _journal.Ecrire("Rôle retiré", $"{a!.Nom} ({a.PrincipalId}) : {a.Role}");
            TempData["Succes"] = _t.F("Rôle retiré à « {0} ». La personne le garde jusqu'à sa prochaine connexion (2 heures au plus).", a.Nom);
        }
        return RedirectToPage(null, null, "roles");
    }

    // ---------- Compte de secours (Admin local)

    [BindProperty] public string? Actuel { get; set; }
    [BindProperty] public string? Nouveau { get; set; }
    [BindProperty] public string? Confirmation { get; set; }
    public DateTime? SecoursModifie { get; private set; }

    public IActionResult OnPostMotDePasse()
    {
        foreach (var k in ModelState.Keys.Where(k => k is not (nameof(Actuel) or nameof(Nouveau) or nameof(Confirmation))).ToList()) ModelState.Remove(k);
        if (!_compte.VerifierActuel(Actuel)) ModelState.AddModelError(nameof(Actuel), "Mot de passe actuel incorrect.");
        else if (CompteSecours.Controler(Nouveau, Confirmation) is string e) ModelState.AddModelError(nameof(Nouveau), e);
        var nouveau = Nouveau;
        Actuel = Nouveau = Confirmation = null;
        if (!ModelState.IsValid) return Afficher();
        _compte.Definir(nouveau!);
        _journal.Ecrire("Mot de passe Admin de secours modifié");
        TempData["Succes"] = "Mot de passe du compte de secours modifié.";
        return RedirectToPage(null, null, "secours");
    }
}
