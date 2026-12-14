using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Execute l'audit de toutes les cibles actives et enregistre les comptages du jour.
/// Une seule execution a la fois ; chaque cible est independante (une panne n'arrete pas les autres).
/// </summary>
public sealed class MoteurAudit
{
    public const string Auteur = "(moteur d'audit)";
    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly Journal _journal;
    private readonly Rapports _rapports;
    private readonly ILogger<MoteurAudit> _log;
    private readonly CollecteAD _ad = new();
    private int _enCours;

    public MoteurAudit(BaseDonnees db, ProtecteurSecrets secrets, Journal journal, Rapports rapports, ILogger<MoteurAudit> log)
    { _db = db; _secrets = secrets; _journal = journal; _rapports = rapports; _log = log; }

    public bool EnCours => Volatile.Read(ref _enCours) == 1;
    public string? Etape { get; private set; }

    // Etapes de l'audit en cours (ou du dernier lance depuis le demarrage du site), affichees en direct sur la page Audits.
    // En memoire seulement : noms de domaines, de controleurs et compteurs, jamais d'identifiants.
    private readonly object _verrouEtapes = new();
    private readonly List<(DateTime Heure, string Texte)> _etapes = new();
    public IReadOnlyList<(DateTime Heure, string Texte)> Etapes { get { lock (_verrouEtapes) return _etapes.ToList(); } }
    private void Noter(string texte)
    {
        lock (_verrouEtapes) { if (_etapes.Count < 1000) _etapes.Add((DateTime.Now, texte)); }
    }

    /// <summary>Lance l'audit en arriere-plan. Faux si un audit est deja en cours.</summary>
    public bool Demarrer(string declenchement, bool envoyerRapports, CancellationToken arret)
    {
        if (Interlocked.CompareExchange(ref _enCours, 1, 0) != 0) return false;
        lock (_verrouEtapes) _etapes.Clear();
        Noter("Audit démarré (" + declenchement + ")");
        _ = Task.Run(async () =>
        {
            try { await ExecuterAsync(declenchement, envoyerRapports, arret); }
            catch (Exception e) { _log.LogError(e, "Echec de l'audit"); }
            finally { Etape = null; Volatile.Write(ref _enCours, 0); }
        });
        return true;
    }

    private async Task ExecuterAsync(string declenchement, bool envoyerRapports, CancellationToken ct)
    {
        var p = _db.LireParametres();
        var jour = DateTime.Today;
        var ex = new Execution { Declenchement = declenchement };
        _db.Executions.Insert(ex);
        _journal.Ecrire("Audit démarré", declenchement, Auteur);
        var comptes = _db.Comptes.FindAll().ToDictionary(c => c.Id);
        var echecs = 0;
        var cibles = 0;

        foreach (var d in _db.Domaines.Find(x => x.Actif).OrderBy(x => x.Nom).ToList())
        {
            if (!d.AuditComptes && !d.AuditOrdinateurs) continue;
            cibles++;
            Etape = $"Domaine « {d.Nom} »";
            try
            {
                var cred = Identifiants(d.CompteServiceId, comptes, d.Nom);
                var r = await Task.Run(() => _ad.Collecter(d, cred, p, jour, ct, t => Noter($"« {d.Nom} » : {t}")), ct);
                Noter($"« {d.Nom} » : enregistrement des résultats");
                if (r.Utilisateurs is not null) Enregistrer(r.Utilisateurs, r.Anomalies);
                if (r.Ordinateurs is not null) Enregistrer(r.Ordinateurs, r.Anomalies);
                if (r.Postes is not null)
                {
                    var nom = d.Nom;
                    _db.Postes.DeleteMany(x => x.Cible == nom);
                    if (r.Postes.Count > 0) _db.Postes.InsertBulk(r.Postes.Take(100000));
                }
                if (r.Comptes is not null)
                {
                    var nom = d.Nom;
                    _db.Utilisateurs.DeleteMany(x => x.Cible == nom);
                    if (r.Comptes.Count > 0) _db.Utilisateurs.InsertBulk(r.Comptes.Take(200000));
                }
                ex.Messages.AddRange(r.Messages);
                if (r.Utilisateurs is { } u) ex.Messages.Add($"« {d.Nom} » : {u.Anomalies} anomalie(s) sur {u.Total} comptes utilisateurs.");
                if (r.Ordinateurs is { } o) ex.Messages.Add($"« {d.Nom} » : {o.Anomalies} anomalie(s) sur {o.Total} ordinateurs.");
                if (r.NetBIOS is not null && r.NetBIOS != d.NomNetBIOS) { d.NomNetBIOS = r.NetBIOS; _db.Domaines.Update(d); }
                Noter($"« {d.Nom} » : terminé" + (r.Utilisateurs is { } u2 ? $", {u2.Anomalies} anomalie(s) comptes" : "") + (r.Ordinateurs is { } o2 ? $", {o2.Anomalies} anomalie(s) ordinateurs" : ""));
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception e)
            {
                echecs++;
                ex.Messages.Add($"ÉCHEC « {d.Nom} » : {Message(e)}");
                Noter($"ÉCHEC « {d.Nom} » : {Message(e)}");
                _log.LogWarning(e, "Audit du domaine {Domaine}", d.Nom);
            }
            _db.Executions.Update(ex);
        }

        foreach (var s in _db.Serveurs.Find(x => x.Actif).OrderBy(x => x.Nom).ToList())
        {
            // Serveur equipe de l'agent local : ses resultats arrivent directement (tache planifiee sur le serveur).
            if (s.AgentActif) continue;
            if (s.CompteServiceId is null) { ex.Messages.Add($"« {s.Nom} » : en attente de l'installation de l'agent."); continue; }
            cibles++;
            Etape = $"Serveur « {s.Nom} »";
            Noter($"« {s.Nom} » : analyse des permissions NTFS");
            try
            {
                if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Audit NTFS disponible uniquement sur Windows.");
                var cred = Identifiants(s.CompteServiceId, comptes, s.Nom);
                var domaines = _db.Domaines.FindAll().ToList();
                string? NetBIOS(string dom) => domaines.FirstOrDefault(x => x.Nom.Equals(dom, StringComparison.OrdinalIgnoreCase))?.NomNetBIOS;
#pragma warning disable CA1416 // garde OperatingSystem.IsWindows() juste au-dessus
                var r = await Task.Run(() => CollecteNTFS.AvecIdentifiants(cred, () => CollecteNTFS.Collecter(s, NetBIOS, jour, ct)), ct);
#pragma warning restore CA1416
                Enregistrer(r.Mesure, r.Anomalies);
                ex.Messages.AddRange(r.Messages);
                ex.Messages.Add($"« {s.Nom} » : {r.Mesure.Anomalies} anomalie(s) sur {r.Mesure.Total} permissions explicites, {r.Dossiers} dossiers analysés.");
                Noter($"« {s.Nom} » : terminé, {r.Dossiers} dossiers analysés, {r.Mesure.Anomalies} anomalie(s)");
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception e)
            {
                echecs++;
                ex.Messages.Add($"ÉCHEC « {s.Nom} » : {Message(e)}");
                Noter($"ÉCHEC « {s.Nom} » : {Message(e)}");
                _log.LogWarning(e, "Audit du serveur {Serveur}", s.Nom);
            }
            _db.Executions.Update(ex);
        }

        ex.Fin = DateTime.UtcNow;
        ex.Statut = cibles == 0 ? "Rien à auditer" : echecs == 0 ? "Terminé" : echecs == cibles ? "Échec" : "Terminé avec erreurs";
        _db.Executions.Update(ex);
        Noter("Audit terminé : " + ex.Statut);
        _journal.Ecrire("Audit terminé", $"{ex.Statut} ({cibles} cible(s), {echecs} en échec)", Auteur);

        // Historique des executions limite a un an.
        _db.Executions.DeleteMany(x => x.Debut < DateTime.UtcNow.AddDays(-366));

        if (envoyerRapports)
        {
            Etape = "Envoi des rapports";
            Noter("Envoi des rapports");
            try { await _rapports.EnvoyerAsync(ex, ct); Noter("Rapports envoyés"); }
            catch (Exception e) { _log.LogWarning(e, "Envoi des rapports"); _journal.Ecrire("Échec de l'envoi des rapports", e.Message, Auteur); }
        }
    }

    private System.Net.NetworkCredential Identifiants(LiteDB.ObjectId? id, Dictionary<LiteDB.ObjectId, CompteService> comptes, string cible)
    {
        if (id is null || !comptes.TryGetValue(id, out var c)) throw new InvalidOperationException("aucun compte d'accès associé");
        var mdp = _secrets.Lire(c.MotDePasseProtege) ?? throw new InvalidOperationException("le compte associé n'a pas de mot de passe");
        return Annuaire.Identifiants(c, mdp);
    }

    private void Enregistrer(Mesure m, List<Anomalie> toutes)
    {
        _db.Mesures.Upsert(m);
        _db.Anomalies.DeleteMany(a => a.Cible == m.Cible && a.Categorie == m.Categorie);
        var liste = toutes.Where(a => a.Categorie == m.Categorie && a.Cible == m.Cible).OrderByDescending(a => a.Score).Take(20000).ToList();
        if (liste.Count > 0) _db.Anomalies.InsertBulk(liste);
    }

    private static string Message(Exception e) => e switch
    {
        System.DirectoryServices.Protocols.LdapException l when l.ErrorCode == 49 => "identifiant ou mot de passe refusé",
        System.DirectoryServices.Protocols.LdapException l when l.ErrorCode is 81 or 91 => "contrôleur injoignable (le bouton « Tester l'accès » de la page Domaines AD précise la cause)",
        _ => e.Message,
    };
}
