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

    public sealed record Alerte(string Message, string? Page, string? Ancre);

    public static List<Alerte> Lire(BaseDonnees db, Traducteur t)
    {
        var alertes = new List<Alerte>();
        var p = db.LireParametres();
        if (p.EntraCertificatExpiration is { } exp && exp - DateTime.UtcNow < TimeSpan.FromDays(JoursAvantExpiration))
        {
            var jours = (int)Math.Floor((exp - DateTime.UtcNow).TotalDays);
            alertes.Add(new Alerte(jours < 0
                ? t.F("Le certificat de l'application Entra a expiré le {0} : la connexion Microsoft et les envois de mail Microsoft 365 ne fonctionnent plus. Recréez-le (Paramètres > Connexion Microsoft).", exp.ToLocalTime().ToString("d"))
                : t.F("Le certificat de l'application Entra expire le {0} (dans {1} jours) : la connexion Microsoft et les envois de mail Microsoft 365 s'arrêteront. Renouvelez-le (Paramètres > Connexion Microsoft).", exp.ToLocalTime().ToString("d"), jours),
                "/Configuration/Parametres", "microsoft"));
        }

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
        return alertes;
    }
}
