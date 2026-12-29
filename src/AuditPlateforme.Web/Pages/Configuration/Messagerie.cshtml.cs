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
    private readonly AutorisationExchange _exchange;

    public MessagerieModel(BaseDonnees db, ProtecteurSecrets secrets, Journal journal, EnvoiMail envoi, Services.Audit.Rapports rapports, AutorisationExchange exchange, ILogger<MessagerieModel> log)
    { _db = db; _secrets = secrets; _journal = journal; _envoi = envoi; _rapports = rapports; _exchange = exchange; _log = log; }

    public bool Local => Valider.EstLocal(HttpContext);
    public AutorisationExchange.EtatDemande? DemandeExchange { get; private set; }
    public const string MessageServeur = "Opération réservée au serveur : ouvrez https://localhost/ dans un navigateur sur le serveur VigieAD (ce navigateur doit pouvoir joindre login.microsoftonline.com).";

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
    [BindProperty] public bool NouveauUtilisateurs { get; set; }
    [BindProperty] public bool NouveauOrdinateurs { get; set; }
    [BindProperty] public bool NouveauServeursFichiers { get; set; }
    [BindProperty] public bool NouveauEntra { get; set; }
    [BindProperty] public string? AdresseTest { get; set; }

    public Messagerie Config { get; private set; } = new();
    public bool MotDePasseExistant => Config.MotDePasseProtege is not null;
    public bool CertificatDisponible { get; private set; }
    public string? CommandesExchange { get; private set; }
    /// <summary>Le compte d'envoi enregistre est en mode Microsoft 365 avec une adresse valide (autorisation automatique possible).</summary>
    public bool ExchangePret { get; private set; }
    /// <summary>Repere remplace dans les commandes par l'adresse saisie (page) ; jamais execute tel quel.</summary>
    public const string RepereBoite = "__BOITE__";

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
        // Instructions preparees des que la connexion Microsoft existe : elles s'affichent des qu'on choisit le mode Microsoft 365,
        // avant meme l'enregistrement ; l'adresse saisie remplace le repere cote navigateur.
        if (!CertificatDisponible) return;
        ExchangePret = Config.Mode == ModesEnvoi.Microsoft365 && AdresseSimple().IsMatch(Config.Expediteur);
        DemandeExchange = _exchange.Etat();
        var p = _db.LireParametres();
        var sp = await _envoi.IdServicePrincipalAsync(ct) ?? "<Enterprise application object ID>";
        var app = p.EntraClientId;
        var bal = RepereBoite;
        CommandesExchange =
$@"# Run once, in PowerShell on your computer (or in Azure Cloud Shell), with an Exchange administrator account.
# Gives VigieAD the right to send ONLY from {bal}.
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
# Removes the other send rights of THIS application (former mailboxes, automatic button): only {bal} stays allowed.
$sp = Get-ServicePrincipal -Identity '{app}'
$ids = @($sp.Identity, $sp.ObjectId, $sp.AppId) | ForEach-Object {{ [string]$_ }} | Where-Object {{ $_ }}
if ($ids) {{ Get-ManagementRoleAssignment -Role 'Application Mail.Send' | Where-Object {{
    $_.Name -ne 'AuditPlateforme - Mail.Send' -and (([string]$_.RoleAssignee -in $ids) -or ([string]$_.RoleAssigneeName -in $ids))
}} | ForEach-Object {{ Write-Host ""Former right removed: $($_.Name)""; Remove-ManagementRoleAssignment -Identity $_.Identity -Confirm:$false }} }}
Test-ServicePrincipalAuthorization -Identity '{app}' -Resource '{bal}' | Format-Table RoleName, InScope
Disconnect-ExchangeOnline -Confirm:$false";
    }

    // ---------- Autorisation automatique de la boite d'envoi (Exchange RBAC for Applications)

    public IActionResult OnPostDemarrerExchange()
    {
        Charger();
        if (!Local) return Retour(erreur: MessageServeur);
        if (Config.Mode != ModesEnvoi.Microsoft365 || !AdresseSimple().IsMatch(Config.Expediteur) || !CertificatDisponible)
            return Retour(erreur: "Enregistrez d'abord le mode Microsoft 365 et l'adresse d'expéditeur.");
        AutorisationExchange.EtatDemande d;
        try { d = _exchange.Demarrer(Config.Expediteur, RetourLocalMicrosoft.PageRetour(Request, "/Configuration/Messagerie")); }
        catch (System.Net.Sockets.SocketException e)
        {
            _log.LogWarning(e, Traducteur.Log("Ecoute locale du retour Microsoft impossible"));
            return Retour(erreur: "Impossible de préparer le retour de connexion sur ce serveur (écoute locale refusée). Réessayez.");
        }
        _journal.Ecrire("Connexion Microsoft demandée", $"autorisation d'envoi depuis {Config.Expediteur}");
        return Redirect(d.UrlAutorisation);
    }

    public IActionResult OnPostAnnulerExchange() { _exchange.Annuler(); return RedirectToPage(); }

    public async Task<IActionResult> OnPostTerminerExchangeAsync(CancellationToken ct)
    {
        Charger();
        if (!Local) return Retour(erreur: MessageServeur);
        var p = _db.LireParametres();
        var sp = string.IsNullOrEmpty(p.EntraServicePrincipalId) ? await _envoi.IdServicePrincipalAsync(ct) : p.EntraServicePrincipalId;
        if (sp is null) { _exchange.Annuler(); return Retour(erreur: "Identifiant de l'application d'entreprise de VigieAD introuvable : utilisez les commandes PowerShell."); }
        try
        {
            var r = await _exchange.TerminerAsync(Config.Expediteur, sp, ct);
            if (r is null) { TempData["Info"] = "La connexion Microsoft n'est pas encore terminée : terminez-la sur la page Microsoft, puis cliquez à nouveau sur « Continuer »."; return RedirectToPage(); }
            _journal.Ecrire("Autorisation d'envoi Exchange", $"Par {r.Administrateur} : rôle « {AutorisationExchange.RoleEnvoi} » limité à {r.Boite}" + (r.DejaPresent ? " (déjà présent)" : "") + (r.AnciensRetires > 0 ? $", {r.AnciensRetires} ancien(s) droit(s) d'envoi retiré(s)" : ""));
            if (r.Avertissements.Count > 0) TempData["Erreur"] = string.Join(" ", r.Avertissements);
            {
                var mc = _db.LireMessagerie();
                var nouvelle = !mc.DroitDonne;
                if (!r.DejaPresent || r.AnciensRetires > 0 || nouvelle) mc.ConfigureeLe = DateTime.UtcNow;
                mc.BoiteAutorisee = mc.Expediteur; mc.AutorisationMethode = "automatique";
                _db.EnregistrerMessagerie(mc);
            }
            return Retour((r.DejaPresent ? $"VigieAD avait déjà le droit d'envoyer depuis {r.Boite}. " : $"VigieAD a maintenant le droit d'envoyer uniquement depuis {r.Boite}. ")
                + (r.AnciensRetires > 0 ? $"Droit d'envoi retiré sur {r.AnciensRetires} ancienne(s) boîte(s). " : "")
                + AutorisationExchange.MessageDelai);
        }
        catch (Exception e) when (e is AutorisationExchange.EchecAutorisation or EnregistrementEntra.EchecInscription or EnregistrementEntra.EchecGraph or HttpRequestException or TaskCanceledException)
        {
            _log.LogWarning(e, Traducteur.Log("Autorisation Exchange automatique en echec"));
            _exchange.Annuler();
            return Retour(erreur: "L'autorisation automatique a échoué : " + AutorisationExchange.Diagnostic(e) + " Les commandes PowerShell ci-dessous font la même chose.");
        }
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
            else if (ModesEnvoi.SmtpMicrosoft(Form.ServeurSmtp)) ModelState.AddModelError("Form.ServeurSmtp", ModesEnvoi.MessageSmtpMicrosoft);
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
        // Changer d'adresse n'accorde aucun droit : l'autorisation reste a faire tant que la nouvelle boite n'est pas autorisee.
        if (change) { m.DernierTestLe = null; if (!m.DroitDonne) m.ConfigureeLe = null; }
        _db.EnregistrerMessagerie(m);

        _journal.Ecrire("Messagerie modifiée", $"mode {m.Mode}, expéditeur {m.Expediteur}"
            + (m.Mode == ModesEnvoi.Smtp ? $", {m.ServeurSmtp}:{m.Port}" : "") 
            + (string.IsNullOrEmpty(Form.MotDePasse) ? "" : " (mot de passe modifié)"));
        return Retour(change ? "Compte d'envoi enregistré. Envoyez un mail de test pour vérifier la réception." : "Configuration enregistrée.");
    }

    // ---------- Activation des envois (independante du compte et des destinataires)

    /// <summary>Commandes PowerShell executees : VigieAD ne peut pas le constater, l'administrateur le declare (journalise).</summary>
    public IActionResult OnPostPowerShellFait()
    {
        var m = _db.LireMessagerie();
        if (m.Mode != ModesEnvoi.Microsoft365 || string.IsNullOrEmpty(m.Expediteur)) return Retour(erreur: "Enregistrez d'abord le compte d'envoi en mode Microsoft 365.");
        m.BoiteAutorisee = m.Expediteur; m.AutorisationMethode = "powershell"; m.ConfigureeLe = DateTime.UtcNow;
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire("Autorisation d'envoi Exchange", $"commandes PowerShell déclarées exécutées pour {m.Expediteur}");
        return Retour(AutorisationExchange.MessageDelai);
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
        if (m.Abonnes.Count >= 50) return Retour(erreur: "50 lignes maximum.");
        if (m.Abonnes.Any(a => a.Adresse.Equals(adresse, StringComparison.OrdinalIgnoreCase) && a.Frequence == NouvelleFrequence))
            return Retour(erreur: "Cette adresse a déjà une ligne avec cette fréquence : modifiez-la dans la liste.");
        var n = new Abonne { Adresse = adresse, Frequence = NouvelleFrequence!, JoindreUtilisateurs = NouveauUtilisateurs, JoindreOrdinateurs = NouveauOrdinateurs, JoindreServeursFichiers = NouveauServeursFichiers, JoindreEntra = NouveauEntra };
        m.Abonnes.Add(n);
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire("Destinataire ajouté", Decrire(n));
        return Retour($"{adresse} : {Frequences.Libelle(n.Frequence).ToLowerInvariant()}.");
    }

    public IActionResult OnPostModifier(string id, string? adresse, string? frequence, bool utilisateurs, bool ordinateurs, bool serveursFichiers, bool entra)
    {
        adresse = adresse?.Trim() ?? "";
        if (!Valider.Courriel(adresse)) return Retour(erreur: "Adresse du destinataire invalide.");
        if (!Frequences.Valide(frequence)) return Retour(erreur: "Fréquence invalide.");
        var m = _db.LireMessagerie();
        var a = m.Abonnes.FirstOrDefault(x => x.Id == id);
        if (a is null) return Retour(erreur: "Destinataire introuvable.");
        if (m.Abonnes.Any(x => x.Id != id && x.Adresse.Equals(adresse, StringComparison.OrdinalIgnoreCase) && x.Frequence == frequence))
            return Retour(erreur: "Cette adresse a déjà une ligne avec cette fréquence.");
        var avant = Decrire(a);
        a.Adresse = adresse; a.Frequence = frequence!;
        a.JoindreUtilisateurs = utilisateurs; a.JoindreOrdinateurs = ordinateurs; a.JoindreServeursFichiers = serveursFichiers; a.JoindreEntra = entra;
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire("Destinataire modifié", $"{avant} -> {Decrire(a)}");
        return Retour($"« {adresse} » : modifications enregistrées.");
    }

    public IActionResult OnPostSupprimer(string id)
    {
        var m = _db.LireMessagerie();
        var a = m.Abonnes.FirstOrDefault(x => x.Id == id);
        if (a is null) return Retour(erreur: "Destinataire introuvable.");
        m.Abonnes.Remove(a);
        var desactive = m.Abonnes.Count == 0 && m.Active;
        if (m.Abonnes.Count == 0) m.Active = false;
        _db.EnregistrerMessagerie(m);
        _journal.Ecrire("Destinataire supprimé", Decrire(a));
        return Retour($"« {a.Adresse} » retiré de la liste." + (desactive ? " Les envois sont désactivés faute de destinataire." : ""));
    }

    private static string Decrire(Abonne a)
    {
        var p = new List<string>();
        if (a.JoindreUtilisateurs) p.Add("utilisateurs");
        if (a.JoindreOrdinateurs) p.Add("ordinateurs");
        if (a.JoindreServeursFichiers) p.Add("serveurs de fichiers");
        if (a.JoindreEntra) p.Add("Entra ID");
        return $"{a.Adresse} : {Frequences.Libelle(a.Frequence)}, pièces jointes : {(p.Count == 0 ? "aucune" : string.Join(", ", p))}";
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
            await _envoi.EnvoyerAsync(new[] { adresse! }, Traducteur.Serveur("VigieAD - mail de test"),
                Traducteur.Serveur("Ce message vérifie que VigieAD peut vous envoyer des mails.") + "\n\n"
                + string.Format(Traducteur.Serveur("Serveur : {0}"), Environment.MachineName) + "\n"
                + string.Format(Traducteur.Serveur("Expéditeur : {0}"), m.Expediteur) + "\n"
                + Traducteur.Serveur("Si vous n'êtes pas à l'origine de ce test, ignorez ce message."),
                delai.Token);
        }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _log.LogWarning(e, Traducteur.Log("Echec du mail de test"));
            _journal.Ecrire("Échec du mail de test", $"{adresse} : {e.Message}");
            // Envoi refuse : le droit n'est plus considere comme fonctionnel (methodes d'autorisation rouvertes, bandeau rouge).
            if (m.DernierTestLe is not null && e.Message.StartsWith("L'application n'a pas le droit d'envoyer", StringComparison.Ordinal)) { m.DernierTestLe = null; _db.EnregistrerMessagerie(m); }
            return Retour(erreur: "Échec de l'envoi : " + (e is OperationCanceledException ? "délai dépassé." : e.Message));
        }
        m.DernierTestLe = DateTime.UtcNow;
        // Un envoi reussi prouve le droit sur la boite actuelle.
        if (m.Mode == ModesEnvoi.Microsoft365 && !m.DroitDonne) { m.BoiteAutorisee = m.Expediteur; m.AutorisationMethode ??= "powershell"; }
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
            _log.LogWarning(e, Traducteur.Log("Echec de l'envoi manuel du rapport"));
            return Retour(erreur: "Échec de l'envoi du rapport : " + (e is OperationCanceledException ? "délai dépassé." : e.Message));
        }
        return Retour("Rapport envoyé à tous les destinataires.");
    }
}
