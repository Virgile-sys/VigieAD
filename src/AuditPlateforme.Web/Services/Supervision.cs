using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Alertes de fonctionnement affichees aux administrateurs et ajoutees aux rapports par mail :
/// certificat Entra proche de l'expiration (connexion Microsoft et envois Graph) et cibles muettes depuis plus de 48 h.
/// </summary>
public static class Supervision
{
    public const int JoursAvantExpiration = 60;
    public static readonly TimeSpan Silence = TimeSpan.FromHours(48);

    public sealed record Alerte(string Message, string? Page, string? Ancre, string Classe = "erreur");

    /// <summary>Runtime minimum (correctifs de securite de .NET 10.0.16) : un runtime plus ancien est signale.</summary>
    public static readonly Version RuntimeMinimum = new(10, 0, 16);
    public static bool RuntimeAJour => Environment.Version >= RuntimeMinimum;
    public static string VersionApplication => typeof(Supervision).Assembly.GetName().Version is { } v ? $"{v.Major}.{v.Minor}.{v.Build}" : "?";

    public static List<Alerte> Lire(BaseDonnees db, Traducteur t)
    {
        var alertes = new List<Alerte>();
        var p = db.LireParametres();
        // Export des logs : panne de plus de 15 min, entrees abandonnees (7 derniers jours), mode non chiffre.
        foreach (var d in db.DestinationsLogs.Find(x => x.Active).ToList())
        {
            var nom = d.Id.ToUpperInvariant();
            var s = db.EtatsExport.FindById(d.Id);
            if (s?.EnEchecDepuis is { } ee && DateTime.UtcNow - ee > TimeSpan.FromMinutes(15))
                alertes.Add(new Alerte(t.F("Export des logs {0} en échec depuis le {1} : {2} Les entrées attendent dans la base.", nom, ee.ToLocalTime().ToString("g"), t.Libre(s.DerniereErreur ?? "")), "/Journal/ExportLogs", d.Id));
            if (s?.DernierAbandon is { } da && DateTime.UtcNow - da < TimeSpan.FromDays(7))
                alertes.Add(new Alerte(t.F("Export des logs {0} : des entrées ont été abandonnées le {1} (file d'attente pleine). Elles restent dans le journal de VigieAD.", nom, da.ToLocalTime().ToString("g")), "/Journal/ExportLogs", d.Id));
            if (!d.Chiffre)
                alertes.Add(new Alerte(t.F("Export des logs {0} non chiffré : le journal circule en clair sur le réseau.", nom), "/Journal/ExportLogs", d.Id, "attention"));
        }
        if (p.EntraCertificatExpiration is { } exp && exp - DateTime.UtcNow < TimeSpan.FromDays(JoursAvantExpiration))
        {
            var jours = (int)Math.Floor((exp - DateTime.UtcNow).TotalDays);
            alertes.Add(new Alerte(jours < 0
                ? t.F("Le certificat de l'application Entra a expiré le {0} : la connexion Microsoft et les envois de mail Microsoft 365 ne fonctionnent plus. Recréez-le (Paramètres > Connexion Microsoft).", exp.ToLocalTime().ToString("d"))
                : t.F("Le certificat de l'application Entra expire le {0} (dans {1} jours) : la connexion Microsoft et les envois de mail Microsoft 365 s'arrêteront. Renouvelez-le (Paramètres > Connexion Microsoft).", exp.ToLocalTime().ToString("d"), jours),
                "/Configuration/Parametres", "microsoft"));
        }

        if (!RuntimeAJour)
            alertes.Add(new Alerte(t.F("Runtime ASP.NET Core {0} : la version {1} ou ultérieure corrige des failles de sécurité. Installez le dernier Hosting Bundle .NET 10 sur le serveur (https://dotnet.microsoft.com/download/dotnet/10.0), puis lancez iisreset.", Environment.Version, RuntimeMinimum),
                "/Configuration/Parametres", null));
        var mail = db.LireMessagerie();
        // Tant qu'aucun mail de test n'a reussi avec la configuration actuelle, aucun rapport n'est garanti : bandeau permanent.
        if (mail.DernierTestLe is null)
        {
            // Mode Microsoft 365 : Exchange peut mettre jusqu'a 2 h a appliquer le droit d'envoi. Pendant ce delai, bandeau orange.
            if (mail.Mode == ModesEnvoi.Microsoft365 && mail.Expediteur != "" && !mail.DroitDonne)
                alertes.Add(new Alerte(t.F("Messagerie non validée : le droit d'envoi n'a pas été donné pour « {0} ». Dans Messagerie, utilisez la méthode 1 ou 2, puis envoyez un mail de test.", mail.Expediteur),
                    "/Configuration/Messagerie", null));
            else if (mail.Mode == ModesEnvoi.Microsoft365 && mail.ConfigureeLe is { } cfg && DateTime.UtcNow - cfg < TimeSpan.FromHours(2))
                alertes.Add(new Alerte(t.F("Messagerie en cours de validation : droit d'envoi donné le {0}. Microsoft peut mettre jusqu'à 2 heures pour appliquer le droit d'envoi (jusqu'à {1}) : envoyez ensuite un mail de test.",
                    cfg.ToLocalTime().ToString("g"), cfg.AddHours(2).ToLocalTime().ToString("t")), "/Configuration/Messagerie", null, "attention"));
            else
                alertes.Add(new Alerte(t["Messagerie non validée : configurez le compte d'envoi puis réussissez un mail de test, sinon aucun rapport ne part."],
                    "/Configuration/Messagerie", null));
        }
        if (mail.Mode == ModesEnvoi.Smtp && ModesEnvoi.SmtpMicrosoft(mail.ServeurSmtp))
            alertes.Add(new Alerte(t.F("Envoi des rapports par SMTP vers « {0} » : {1} Les rapports risquent de ne plus partir.", mail.ServeurSmtp, t[ModesEnvoi.MessageSmtpMicrosoft]),
                "/Configuration/Messagerie", null));
        if (p.AuditEntraClientId != "" && p.AuditEntraCertificatExpiration is { } expA && expA - DateTime.UtcNow < TimeSpan.FromDays(JoursAvantExpiration))
            alertes.Add(new Alerte(t.F("Le certificat de l'application d'audit Entra ID expire le {0} : l'audit Entra ID s'arrêtera. Oubliez puis recréez l'application (Configuration > Microsoft Entra ID).", expA.ToLocalTime().ToString("d")),
                "/Configuration/EntraID", null));

        var maintenant = DateTime.UtcNow;
        // Une cible jamais remontee n'est signalee qu'une fois la plateforme en service depuis plus de 48 h.
        var enService = db.Executions.Exists(x => x.Debut < maintenant - Silence);
        var dernieres = db.Mesures.Find(m => m.MesureLe > maintenant.AddDays(-90)).GroupBy(m => m.Cible, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Max(m => m.MesureLe), StringComparer.OrdinalIgnoreCase);
        void Verifier(string nom, DateTime? derniere, string page)
        {
            if (derniere is { } d && maintenant - d > Silence)
                alertes.Add(new Alerte(t.F("« {0} » n'a rien remonté depuis le {1} (plus de 48 h) : vérifiez la cible et la page Audits.", nom, d.ToLocalTime().ToString("g")), page, null));
            else if (derniere is null && enService)
                alertes.Add(new Alerte(t.F("« {0} » n'a encore jamais remonté de résultat : vérifiez la cible et la page Audits.", nom), page, null));
        }
        foreach (var d in db.Domaines.Find(x => x.Actif).Where(x => x.AuditComptes || x.AuditOrdinateurs))
            Verifier(d.Nom, dernieres.TryGetValue(d.Nom, out var v) ? v : null, "/Configuration/Domaines");
        foreach (var s in db.Serveurs.Find(x => x.Actif))
        {
            var derniere = s.AgentActif ? s.AgentDerniereRemontee : dernieres.TryGetValue(s.Nom, out var v) ? v : null;
            if (s.AgentActif && derniere is null && s.AgentInscritLe is { } inscrit && maintenant - inscrit <= Silence) continue;
            Verifier(s.Nom, derniere, "/Configuration/Serveurs");
        }
        // Locataire Entra ID : seulement s'il a deja remonte (le premier audit suit la creation de l'application).
        if (p.AuditEntraActif && p.AuditEntraNom != "" && dernieres.TryGetValue(p.AuditEntraNom, out var ve))
            Verifier(p.AuditEntraNom, ve, "/Configuration/EntraID");
        return alertes;
    }
}
