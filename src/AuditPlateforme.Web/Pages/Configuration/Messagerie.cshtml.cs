using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

public partial class MessagerieModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly Journal _journal;
    private readonly EnvoiMail _envoi;
    private readonly Services.Audit.Rapports _rapports;
    private readonly ILogger<MessagerieModel> _log;

    public MessagerieModel(BaseDonnees db, ProtecteurSecrets secrets, Journal journal, EnvoiMail envoi, Services.Audit.Rapports rapports, ILogger<MessagerieModel> log)
    { _db = db; _secrets = secrets; _journal = journal; _envoi = envoi; _rapports = rapports; _log = log; }

    // Adresse "simple" exigee en mode Microsoft 365 : elle est reprise telle quelle dans les commandes Exchange.
    [GeneratedRegex(@"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")]
    private static partial Regex AdresseSimple();

    public class Formulaire
    {
        public bool Active { get; set; }
        public string Mode { get; set; } = ModesEnvoi.Microsoft365;
        public string Expediteur { get; set; } = "";
        public string ServeurSmtp { get; set; } = "";
        public int Port { get; set; } = 587;
        public string? Identifiant { get; set; }
        public string? MotDePasse { get; set; }
    }

    [BindProperty] public Formulaire Form { get; set; } = new();
    [BindProperty] public string? NouvelleAdresse { get; set; }
    [BindProperty] public string? NouvelleFrequence { get; set; }
    [BindProperty] public string? AdresseCible { get; set; }
    [BindProperty] public string? AdresseTest { get; set; }

    public Messagerie Config { get; private set; } = new();
    public bool MotDePasseExistant => Config.MotDePasseProtege is not null;
    public bool CertificatDisponible { get; private set; }
    public string? CommandesExchange { get; private set; }

    private void Charger()
    {
        Config = _db.LireMessagerie();
        CertificatDisponible = _db.LireParametres().EntraCertificatProtege is not null;
    }

    public async Task OnGetAsync(CancellationToken ct)
    {
        Charger();
        Form = new Formulaire
        {
            Active = Config.Active, Mode = Config.Mode, Expediteur = Config.Expediteur,
            ServeurSmtp = Config.ServeurSmtp, Port = Config.Port, Identifiant = Config.Identifiant,
        };
        AdresseTest = Config.DernierTestAdresse ?? Config.Abonnes.FirstOrDefault()?.Adresse;
        NouvelleFrequence = Frequences.Quotidienne;
        await PreparerCommandesAsync(ct);
    }

    private async Task PreparerCommandesAsync(CancellationToken ct)
    {
        if (Config.Mode != ModesEnvoi.Microsoft365 || !AdresseSimple().IsMatch(Config.Expediteur) || !CertificatDisponible) return;
        var p = _db.LireParametres();
        var sp = await _envoi.IdServicePrincipalAsync(ct) ?? "<ID d'objet de l'application d'entreprise>";
        var app = p.EntraClientId;
        var bal = Config.Expediteur;
        CommandesExchange =
$@"# A executer une fois, sur un poste d'administration, avec un compte administrateur Exchange.
# Donne a la plateforme le droit d'envoyer UNIQUEMENT depuis {bal}.
if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {{ Install-Module ExchangeOnlineManagement -Scope CurrentUser }}
Connect-ExchangeOnline
if (-not (Get-ServicePrincipal -Identity '{app}' -ErrorAction SilentlyContinue)) {{
    New-ServicePrincipal -AppId '{app}' -ObjectId '{sp}' -DisplayName 'Plateforme audit'
}}
$filtre = ""PrimarySmtpAddress -eq '{bal}'""
if (Get-ManagementScope -Identity 'AuditPlateforme - expediteur' -ErrorAction SilentlyContinue) {{
    Set-ManagementScope -Identity 'AuditPlateforme - expediteur' -RecipientRestrictionFilter $filtre
}} else {{
    New-ManagementScope -Name 'AuditPlateforme - expediteur' -RecipientRestrictionFilter $filtre
}}
if (-not (Get-ManagementRoleAssignment -Identity 'AuditPlateforme - Mail.Send' -ErrorAction SilentlyContinue)) {{
    New-ManagementRoleAssignment -Name 'AuditPlateforme - Mail.Send' -App '{app}' -Role 'Application Mail.Send' -CustomResourceScope 'AuditPlateforme - expediteur'
}}
Test-ServicePrincipalAuthorization -Identity '{app}' -Resource '{bal}' | Format-Table RoleName, InScope
Disconnect-ExchangeOnline -Confirm:$false";
    }

    private IActionResult Retour(string? succes = null, string? erreur = null)
    {
        if (succes is not null) TempData["Succes"] = succes;
        if (erreur is not null) TempData["Erreur"] = erreur;
        return RedirectToPage();
    }

    // ---------- Compte d'envoi

    public async Task<IActionResult> OnPostEnregistrerAsync(CancellationToken ct)
    {
        Charger();
        foreach (var k in ModelState.Keys.Where(k => !k.StartsWith("Form.")).ToList()) ModelState.Remove(k);
        Form.Expediteur = Form.Expediteur?.Trim() ?? "";
        Form.ServeurSmtp = Form.ServeurSmtp?.Trim() ?? "";
        Form.Identifiant = Form.Identifiant?.Trim() ?? "";

        if (!ModesEnvoi.Valide(Form.Mode)) ModelState.AddModelError("Form.Mode", "Mode inconnu.");
        if (Form.Mode == ModesEnvoi.Microsoft365)
        {
            if (!AdresseSimple().IsMatch(Form.Expediteur)) ModelState.AddModelError("Form.Expediteur", "Adresse invalide (lettres, chiffres et . _ % + - uniquement).");
            if (!CertificatDisponible) ModelState.AddModelError("Form.Mode", "Ce mode utilise le certificat créé par l'inscription automatique de l'application. Configurez d'abord la connexion Microsoft (Configuration > Paramètres), ou choisissez SMTP.");
        }
        else
        {
            if (!Valider.Courriel(Form.Expediteur)) ModelState.AddModelError("Form.Expediteur", "Adresse invalide.");
            if (!Valider.Hote(Form.ServeurSmtp)) ModelState.AddModelError("Form.ServeurSmtp", "Nom d'hôte invalide.");
            if (Form.Port is < 1 or > 65535) ModelState.AddModelError("Form.Port", "Port invalide.");
            if (Form.Identifiant != "" && !Valider.Courriel(Form.Identifiant) && !Valider.Compte(Form.Identifiant))
                ModelState.AddModelError("Form.Identifiant", "Identifiant invalide.");
            if (Form.MotDePasse?.Length > 256) ModelState.AddModelError("Form.MotDePasse", "Mot de passe trop long.");
        }
        if (!ModelState.IsValid) { await PreparerCommandesAsync(ct); return Page(); }

        var m = Config;
        var change = m.Mode != Form.Mode || m.Expediteur != Form.Expediteur || !string.IsNullOrEmpty(Form.MotDePasse)
            || (Form.Mode == ModesEnvoi.Smtp && (m.ServeurSmtp != Form.ServeurSmtp || m.Port != Form.Port || m.Identifiant != Form.Identifiant));
        m.Mode = Form.Mode;
        m.Expediteur = Form.Expediteur;
        if (Form.Mode == ModesEnvoi.Smtp)
        {
            m.ServeurSmtp = Form.ServeurSmtp;
            m.Port = Form.Port;
            m.Identifiant = Form.Identifiant;
            if (!string.IsNullOrEmpty(Form.MotDePasse)) m.MotDePasseProtege = _secrets.Proteger(Form.MotDePasse);
        }
        else
        {
            // Aucun mot de passe n'est utile en mode Microsoft 365 : on n'en conserve pas.
            m.Identifiant = "";
            m.MotDePasseProtege = null;
        }
        if (change) m.DernierTestLe = null;
        _db.EnregistrerMessagerie(m);

        _journal.Ecrire("Messagerie modifiée", $"mode {m.Mode}, expéditeur {m.Expediteur}"
            + (m.Mode == ModesEnvoi.Smtp ? $", {m.ServeurSmtp}:{m.Port}" : "") 
            + (string.IsNullOrEmpty(Form.MotDePasse) ? "" : " (mot de passe modifié)"));
        return Retour(change ? "Compte d'envoi enregistré. Envoyez un mail de test pour vérifier la réception." : "Configuration enregistrée.");
    }

    // ---------- Activation des envois (independante du compte et des destinataires)

    public IActionResult OnPostJoindreParc(bool joindre)
    {
        var m = _db.LireMessagerie();
        m.JoindreParc = joindre;
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire(joindre ? "Parc joint aux rapports" : "Parc retiré des rapports");
        return Retour(joindre ? "Le parc informatique sera joint aux rapports." : "Le parc informatique ne sera plus joint aux rapports.");
    }

    public IActionResult OnPostRevocation(bool tolerer)
    {
        var m = _db.LireMessagerie();
        m.RevocationTolerante = tolerer;
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire(tolerer ? "SMTP : révocation injoignable tolérée" : "SMTP : vérification de révocation stricte");
        return Retour(tolerer ? "Révocation injoignable tolérée pour le SMTP. Ouvrez de préférence les flux HTTP vers les CRL/OCSP, puis revenez au mode strict."
            : "Vérification de révocation stricte rétablie.");
    }

    public IActionResult OnPostJoindreUtilisateurs(bool joindre)
    {
        var m = _db.LireMessagerie();
        m.JoindreUtilisateurs = joindre;
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire(joindre ? "Utilisateurs joints aux rapports" : "Utilisateurs retirés des rapports");
        return Retour(joindre ? "La liste des utilisateurs sera jointe aux rapports." : "La liste des utilisateurs ne sera plus jointe aux rapports.");
    }

    public IActionResult OnPostActiver(bool activer)
    {
        var m = _db.LireMessagerie();
        if (activer)
        {
            if (string.IsNullOrEmpty(m.Expediteur)) return Retour(erreur: "Enregistrez d'abord le compte d'envoi (section 1).");
            if (m.Abonnes.Count == 0) return Retour(erreur: "Ajoutez d'abord au moins un destinataire (section 2).");
        }
        m.Active = activer;
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire(activer ? "Envoi des rapports activé" : "Envoi des rapports désactivé");
        return Retour(activer ? "Envoi des rapports activé." : "Envoi des rapports désactivé.");
    }

    // ---------- Destinataires

    public IActionResult OnPostAjouter()
    {
        var adresse = NouvelleAdresse?.Trim() ?? "";
        if (!Valider.Courriel(adresse)) return Retour(erreur: "Adresse du destinataire invalide.");
        if (!Frequences.Valide(NouvelleFrequence)) return Retour(erreur: "Fréquence invalide.");
        var m = _db.LireMessagerie();
        var existant = m.Abonnes.FirstOrDefault(a => a.Adresse.Equals(adresse, StringComparison.OrdinalIgnoreCase));
        if (existant is null && m.Abonnes.Count >= 50) return Retour(erreur: "50 destinataires maximum.");
        if (existant is not null) existant.Frequence = NouvelleFrequence!;
        else m.Abonnes.Add(new Abonne { Adresse = adresse, Frequence = NouvelleFrequence! });
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire(existant is null ? "Destinataire ajouté" : "Destinataire modifié", $"{adresse} : {Frequences.Libelle(NouvelleFrequence!)}");
        return Retour($"{adresse} : {Frequences.Libelle(NouvelleFrequence!).ToLowerInvariant()}.");
    }

    public IActionResult OnPostSupprimer()
    {
        var m = _db.LireMessagerie();
        var n = m.Abonnes.RemoveAll(a => a.Adresse.Equals(AdresseCible, StringComparison.OrdinalIgnoreCase));
        if (n == 0) return Retour(erreur: "Destinataire introuvable.");
        if (m.Abonnes.Count == 0) m.Active = false;
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire("Destinataire supprimé", AdresseCible!);
        return Retour($"« {AdresseCible} » ne recevra plus de mails." + (m.Active ? "" : " Les envois sont désactivés faute de destinataire."));
    }

    // ---------- Test d'envoi et envoi immediat du rapport

    public async Task<IActionResult> OnPostEnvoyerTestAsync(CancellationToken ct)
    {
        var adresse = AdresseTest?.Trim();
        if (!Valider.Courriel(adresse)) return Retour(erreur: "Adresse de test invalide.");
        var m = _db.LireMessagerie();
        try
        {
            using var delai = CancellationTokenSource.CreateLinkedTokenSource(ct);
            delai.CancelAfter(TimeSpan.FromSeconds(60));
            await _envoi.EnvoyerAsync(new[] { adresse! }, "VigieAD - mail de test",
                $"Ce message vérifie que VigieAD peut vous envoyer des mails.\n\n"
                + $"Serveur : {Environment.MachineName}\nExpéditeur : {m.Expediteur}\nSi vous n'êtes pas à l'origine de ce test, ignorez ce message.",
                delai.Token);
        }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _log.LogWarning(e, "Echec du mail de test");
            _journal.Ecrire("Échec du mail de test", $"{adresse} : {e.Message}");
            return Retour(erreur: "Échec de l'envoi : " + (e is OperationCanceledException ? "délai dépassé." : e.Message));
        }
        m.DernierTestLe = DateTime.UtcNow;
        m.DernierTestAdresse = adresse;
        m.DernierTestVia = m.Mode == ModesEnvoi.Smtp ? $"SMTP {m.ServeurSmtp}" : "Microsoft 365";
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire("Mail de test envoyé", adresse!);
        return Retour($"Mail de test envoyé à « {adresse} ».");
    }

    /// <summary>Envoie tout de suite le rapport du dernier audit a tous les destinataires (diagnostic des envois automatiques).</summary>
    public async Task<IActionResult> OnPostEnvoyerRapportAsync(CancellationToken ct)
    {
        var ex = _db.Executions.Query().OrderByDescending(x => x.Debut).FirstOrDefault();
        if (ex is null) return Retour(erreur: "Aucun audit n'a encore été réalisé : lancez-en un depuis la page Audits.");
        if (_db.LireMessagerie().Abonnes.Count == 0) return Retour(erreur: "Ajoutez d'abord au moins un destinataire (section 2).");
        try
        {
            using var delai = CancellationTokenSource.CreateLinkedTokenSource(ct);
            delai.CancelAfter(TimeSpan.FromSeconds(120));
            await _rapports.EnvoyerAsync(ex, delai.Token, manuel: true);
        }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _log.LogWarning(e, "Echec de l'envoi manuel du rapport");
            return Retour(erreur: "Échec de l'envoi du rapport : " + (e is OperationCanceledException ? "délai dépassé." : e.Message));
        }
        return Retour("Rapport envoyé à tous les destinataires.");
    }
}
