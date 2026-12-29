using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Lance l'audit chaque jour a l'heure choisie (heure du serveur). Si le site etait arrete a cette heure,
/// l'audit du jour est lance des le redemarrage (rattrapage).
/// </summary>
public sealed class Planificateur : BackgroundService
{
    private readonly BaseDonnees _db;
    private readonly MoteurAudit _moteur;
    private readonly EtatPlateforme _etat;
    private readonly ILogger<Planificateur> _log;

    public Planificateur(BaseDonnees db, MoteurAudit moteur, EtatPlateforme etat, ILogger<Planificateur> log)
    { _db = db; _moteur = moteur; _etat = etat; _log = log; }

    protected override async Task ExecuteAsync(CancellationToken arret)
    {
        // Pas d'audit tant que le premier lancement n'est pas termine (mot de passe Admin a definir).
        while (_etat.ModeConfiguration && !arret.IsCancellationRequested) await Task.Delay(TimeSpan.FromSeconds(30), arret);
        await Task.Delay(TimeSpan.FromSeconds(20), arret);
        while (!arret.IsCancellationRequested)
        {
            try
            {
                var p = _db.LireParametres();
                var maintenant = DateTime.Now;
                if (TimeSpan.TryParse(p.HeureAudit, out var heure) && maintenant.TimeOfDay >= heure
                    && p.DernierAuditPlanifie?.Date != maintenant.Date && !_moteur.EnCours)
                {
                    // Note avant de lancer : jamais deux audits planifies le meme jour, meme en cas d'erreur.
                    p.DernierAuditPlanifie = maintenant.Date;
                    _db.EnregistrerParametres(p);
                    _moteur.Demarrer("Planifié", envoyerRapports: true, arret);
                }
            }
            catch (Exception e) { _log.LogError(e, Traducteur.Log("Planificateur")); }
            try { PurgerJournalSiBesoin(); } catch (Exception e) { _log.LogError(e, Traducteur.Log("Purge du journal")); }
            await Task.Delay(TimeSpan.FromSeconds(30), arret);
        }
    }

    private DateTime? _dernierepurge;

    /// <summary>Conservation du journal appliquee une fois par jour (reglage Journal), suppression elle-meme journalisee.</summary>
    private void PurgerJournalSiBesoin()
    {
        if (_dernierepurge?.Date == DateTime.Today) return;
        _dernierepurge = DateTime.Today;
        var p = _db.LireParametres();
        var m = _db.PurgerMesures(p.MesuresJours);
        if (m > 0) _db.AjouterEvenement(new EvenementJournal { Utilisateur = "(VigieAD)", Action = "Conservation de l'historique appliquée", Detail = $"{m} mesure(s) quotidienne(s) supprimée(s)" });
        if (p.JournalJours <= 0 && p.JournalMaxEntrees <= 0) { PurgerArchives(); return; }
        var n = _db.PurgerJournal(p.JournalJours, p.JournalMaxEntrees);
        if (n > 0) _db.AjouterEvenement(new EvenementJournal { Utilisateur = "(VigieAD)", Action = "Conservation du journal appliquée", Detail = $"{n} entrée(s) supprimée(s)" });
        PurgerArchives();
    }

    private void PurgerArchives()
    {
        var a = ArchivesAudit.Purger(_db);
        if (a > 0) _db.AjouterEvenement(new EvenementJournal { Utilisateur = "(VigieAD)", Action = "Conservation des archives appliquée", Detail = $"{a} archive(s) d'audit supprimée(s)" });
    }
}
