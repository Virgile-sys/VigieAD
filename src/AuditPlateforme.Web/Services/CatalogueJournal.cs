using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Code stable, categorie et gravite de chaque action du journal. Le code ne depend ni de la langue ni du libelle :
/// c'est sur lui que se posent les filtres et les alertes. Ne jamais renommer un code deja livre.
/// Toute nouvelle action de _journal.Ecrire doit etre ajoutee ici (controle : verifier-catalogue.py).
/// </summary>
public static class CatalogueJournal
{
    /// <summary>Niveau : gravite syslog, 3 erreur, 4 avertissement, 5 notable, 6 information. Resultat : success ou failure.</summary>
    public sealed record Type(string Code, string Categorie, int Niveau, string Resultat = "success");

    private static readonly Type Inconnu = new("other", "other", 5, "unknown");

    public static (Type Type, int Niveau, string Resultat) Classer(EvenementJournal e)
    {
        var t = Actions.GetValueOrDefault(e.Action ?? "", Inconnu);
        var d = e.Detail ?? "";
        // Actions dont le resultat n'est que dans le detail.
        return t.Code switch
        {
            "access.ad.test" or "access.server.test" when d.Contains(" : échec - ", StringComparison.Ordinal) => (t, 4, "failure"),
            "log.export.test" when d.Contains(" : échec - ", StringComparison.Ordinal) => (t, 4, "failure"),
            "audit.finish" when d.StartsWith("Échec", StringComparison.Ordinal) => (t, 3, "failure"),
            "audit.finish" when d.StartsWith("Terminé avec erreurs", StringComparison.Ordinal) => (t, 4, "failure"),
            _ => (t, t.Niveau, t.Resultat),
        };
    }

    public static readonly IReadOnlyDictionary<string, Type> Actions = new Dictionary<string, Type>(StringComparer.Ordinal)
    {
        ["Connexion Microsoft"] = new("auth.microsoft.login", "authentication", 5),
        ["Connexion Microsoft refusée"] = new("auth.microsoft.denied", "authentication", 4, "failure"),
        ["Déconnexion"] = new("auth.logout", "authentication", 6),
        ["Connexion Admin de secours"] = new("auth.breakglass.login", "authentication", 4),
        ["Échec de connexion Admin de secours"] = new("auth.breakglass.failed", "authentication", 4, "failure"),
        ["Mot de passe Admin de secours défini"] = new("auth.breakglass.password_set", "authentication", 5),
        ["Mot de passe Admin de secours modifié"] = new("auth.breakglass.password_change", "authentication", 4),
        ["Mot de passe Admin de secours réinitialisé"] = new("auth.breakglass.password_reset", "authentication", 4),
        ["Connexion Microsoft demandée"] = new("entra.signin.requested", "configuration", 5),
        ["Connexion Microsoft déconnectée"] = new("entra.app.disconnected", "configuration", 4),
        ["Inscription Entra ID automatique"] = new("entra.app.registered", "configuration", 5),
        ["Adresse du site déclarée dans Entra ID"] = new("entra.address.declared", "configuration", 5),
        ["Rôles activés"] = new("roles.enabled", "configuration", 4),
        ["Session de gestion des rôles ouverte"] = new("roles.session.opened", "configuration", 5),
        ["Session de gestion des rôles fermée"] = new("roles.session.closed", "configuration", 6),
        ["Configuration initiale"] = new("config.initial", "configuration", 5),
        ["Paramètres généraux modifiés"] = new("config.general.changed", "configuration", 5),
        ["Paramètres du certificat HTTPS modifiés"] = new("config.certificate.changed", "configuration", 5),
        ["Criticité Entra ID modifiée"] = new("config.severity.entra.changed", "configuration", 5),
        ["Criticité des comptes utilisateurs modifiée"] = new("config.severity.users.changed", "configuration", 5),
        ["Criticité des ordinateurs modifiée"] = new("config.severity.hosts.changed", "configuration", 5),
        ["Criticité des serveurs de fichiers modifiée"] = new("config.severity.files.changed", "configuration", 5),
        ["Configuration exportée"] = new("config.export", "configuration", 4),
        ["Configuration importée"] = new("config.import", "configuration", 4),
        ["Import de configuration refusé"] = new("config.import.denied", "configuration", 4, "failure"),
        ["Domaine ajouté"] = new("domain.created", "configuration", 5),
        ["Domaine modifié"] = new("domain.changed", "configuration", 5),
        ["Domaine supprimé"] = new("domain.deleted", "configuration", 4),
        ["Compte d'audit ajouté"] = new("account.created", "configuration", 5),
        ["Compte d'audit modifié"] = new("account.changed", "configuration", 5),
        ["Compte d'audit supprimé"] = new("account.deleted", "configuration", 4),
        ["Serveur de fichiers ajouté"] = new("server.created", "configuration", 5),
        ["Serveur de fichiers modifié"] = new("server.changed", "configuration", 5),
        ["Serveur de fichiers supprimé"] = new("server.deleted", "configuration", 4),
        ["Application d'audit Entra ID créée"] = new("entra.audit_app.created", "configuration", 5),
        ["Application d'audit Entra ID oubliée"] = new("entra.audit_app.forgotten", "configuration", 4),
        ["Autorisations de l'application d'audit Entra ID mises à jour"] = new("entra.audit_app.updated", "configuration", 5),
        ["Audit Entra ID activé"] = new("entra.audit.enabled", "configuration", 5),
        ["Audit Entra ID désactivé"] = new("entra.audit.disabled", "configuration", 4),
        ["Comptes d'urgence Entra ID modifiés"] = new("entra.emergency.changed", "configuration", 4),
        ["Test d'accès AD"] = new("access.ad.test", "audit", 6),
        ["Test d'accès serveur"] = new("access.server.test", "audit", 6),
        ["Audit lancé manuellement"] = new("audit.manual_start", "audit", 6),
        ["Audit démarré"] = new("audit.start", "audit", 6),
        ["Audit terminé"] = new("audit.finish", "audit", 6),
        ["Actualisation demandée"] = new("audit.refresh", "audit", 6),
        ["Scan NTFS en échec"] = new("agent.scan.failed", "agent", 3, "failure"),
        ["Agent inscrit"] = new("agent.enrolled", "agent", 5),
        ["Agent révoqué"] = new("agent.revoked", "agent", 4),
        ["Script d'agent généré"] = new("agent.script.generated", "agent", 5),
        ["Inscription d'agent refusée"] = new("agent.enroll.denied", "agent", 4, "failure"),
        ["Envoi d'agent refusé"] = new("agent.upload.denied", "agent", 4, "failure"),
        ["Requête d'agent refusée"] = new("agent.request.denied", "agent", 4, "failure"),
        ["Messagerie modifiée"] = new("mail.config.changed", "mail", 5),
        ["Autorisation d'envoi Exchange"] = new("mail.exchange.authorized", "mail", 5),
        ["SMTP : révocation injoignable tolérée"] = new("mail.smtp.revocation_soft", "mail", 4),
        ["SMTP : vérification de révocation stricte"] = new("mail.smtp.revocation_strict", "mail", 5),
        ["Destinataire ajouté"] = new("mail.recipient.created", "mail", 5),
        ["Destinataire modifié"] = new("mail.recipient.changed", "mail", 5),
        ["Destinataire supprimé"] = new("mail.recipient.deleted", "mail", 5),
        ["Envoi des rapports activé"] = new("mail.reports.enabled", "mail", 5),
        ["Envoi des rapports désactivé"] = new("mail.reports.disabled", "mail", 4),
        ["Mail de test envoyé"] = new("mail.test.sent", "mail", 6),
        ["Échec du mail de test"] = new("mail.test.failed", "mail", 4, "failure"),
        ["Rapport envoyé"] = new("mail.report.sent", "mail", 6),
        ["Rapports non envoyés"] = new("mail.report.skipped", "mail", 5),
        ["Aucun rapport à envoyer aujourd'hui"] = new("mail.report.none", "mail", 6),
        ["Échec de l'envoi d'un rapport"] = new("mail.report.failed", "mail", 3, "failure"),
        ["Échec de l'envoi des rapports"] = new("mail.reports.failed", "mail", 3, "failure"),
        ["Export Entra ID"] = new("data.export.entra", "data", 5),
        ["Export Entra ID (CSV)"] = new("data.export.entra_csv", "data", 5),
        ["Rapport des serveurs de fichiers téléchargé"] = new("data.export.files", "data", 5),
        ["Export du parc informatique"] = new("data.export.hosts", "data", 5),
        ["Export des utilisateurs"] = new("data.export.users", "data", 5),
        ["Export des anomalies"] = new("data.export.anomalies", "data", 5),
        ["Journal exporté (CSV)"] = new("data.export.journal", "data", 5),
        ["Sauvegarde de la base"] = new("system.backup", "system", 6),
        ["Conservation du journal modifiée"] = new("log.retention.changed", "system", 4),
        ["Conservation du journal appliquée"] = new("log.purged", "system", 4),
        ["Conservation de l'historique modifiée"] = new("history.retention.changed", "system", 5),
        ["Conservation de l'historique appliquée"] = new("history.purged", "system", 6),
        ["Conservation des archives modifiée"] = new("archive.retention.changed", "system", 4),
        ["Conservation des archives appliquée"] = new("archive.purged", "system", 6),
        ["Archivage d'audit en échec"] = new("archive.failed", "system", 3, "failure"),
        ["Archive d'audit téléchargée"] = new("data.export.archive", "data", 5),
        ["Archive d'audit supprimée"] = new("archive.deleted", "system", 4),
        ["Export des logs modifié"] = new("log.export.changed", "system", 4),
        ["Export des logs activé"] = new("log.export.enabled", "system", 4),
        ["Export des logs désactivé"] = new("log.export.disabled", "system", 4),
        ["Export des logs interrompu"] = new("log.export.failing", "system", 3, "failure"),
        ["Export des logs rétabli"] = new("log.export.restored", "system", 5),
        ["Export des logs : entrées abandonnées"] = new("log.export.dropped", "system", 3, "failure"),
        ["Test d'export des logs"] = new("log.export.test", "system", 6),
    };
}
