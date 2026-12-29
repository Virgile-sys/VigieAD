using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Sauvegarde quotidienne de la base (Donnees\Sauvegardes\audit-AAAAMMJJ.db) une heure avant l'audit, 30 jours de retention.
/// Le dossier herite des droits restreints de Donnees. Restauration : arreter le site, remplacer Donnees\audit.db.
/// </summary>
public sealed class SauvegardeBase : BackgroundService
{
    public const int Retention = 30;
    private readonly BaseDonnees _db;
    private readonly CheminsApplication _chemins;
    private readonly Journal _journal;
    private readonly Audit.MoteurAudit _moteur;
    private readonly ILogger<SauvegardeBase> _log;

    public SauvegardeBase(BaseDonnees db, CheminsApplication chemins, Journal journal, Audit.MoteurAudit moteur, ILogger<SauvegardeBase> log)
    { _db = db; _chemins = chemins; _journal = journal; _moteur = moteur; _log = log; }

    public string Dossier => Path.Combine(_chemins.Donnees, "Sauvegardes");

    protected override async Task ExecuteAsync(CancellationToken arret)
    {
        await Task.Delay(TimeSpan.FromMinutes(2), arret);
        while (!arret.IsCancellationRequested)
        {
            try
            {
                Directory.CreateDirectory(Dossier);
                var fichier = Path.Combine(Dossier, $"audit-{DateTime.Now:yyyyMMdd}.db");
                // Une sauvegarde par jour, une heure avant l'audit (la copie n'est pas transactionnelle : elle ne doit pas
                // chevaucher l'audit), ou au premier passage apres cette heure si le site etait arrete, jamais pendant un audit.
                var heure = TimeSpan.TryParse(_db.LireParametres().HeureAudit, out var h) ? h : TimeSpan.FromHours(2);
                var debut = heure - TimeSpan.FromHours(1);
                if (debut < TimeSpan.Zero) debut += TimeSpan.FromDays(1);
                if (!File.Exists(fichier) && DateTime.Now.TimeOfDay >= debut && !_moteur.EnCours)
                {
                    _db.Sauvegarder(fichier);
                    foreach (var ancien in Directory.GetFiles(Dossier, "audit-*.db")
                                 .Where(f => File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-Retention)))
                        File.Delete(ancien);
                    _journal.Ecrire("Sauvegarde de la base", Path.GetFileName(fichier), "Système");
                }
            }
            catch (Exception e) { _log.LogError(e, Traducteur.Log("Sauvegarde de la base")); }
            await Task.Delay(TimeSpan.FromMinutes(15), arret);
        }
    }
}
