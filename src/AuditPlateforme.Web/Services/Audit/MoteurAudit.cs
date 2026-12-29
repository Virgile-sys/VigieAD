using AuditPlateforme.Web.Services;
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
    private readonly CollecteEntra _entra;
    private readonly CollecteAD _ad = new();
    private int _enCours;

    private readonly AgentsNtfs _agents;
    public MoteurAudit(BaseDonnees db, ProtecteurSecrets secrets, Journal journal, Rapports rapports, CollecteEntra entra, AgentsNtfs agents, ILogger<MoteurAudit> log)
    { _db = db; _secrets = secrets; _journal = journal; _rapports = rapports; _entra = entra; _agents = agents; _log = log; }

    /// <summary>Perimetres d'un audit lance a la main (l'audit planifie couvre toujours tout).</summary>
    public static class Perimetres
    {
        public const string Tous = "tous", Utilisateurs = "utilisateurs", Ordinateurs = "ordinateurs", Entra = "entra", Fichiers = "fichiers";
        public static readonly string[] Liste = { Tous, Utilisateurs, Ordinateurs, Entra, Fichiers };
        public static string Libelle(string p) => p switch
        {
            Utilisateurs => "utilisateurs", Ordinateurs => "ordinateurs", Entra => "Entra ID", Fichiers => "serveurs de fichiers", _ => "tous les audits",
        };
    }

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
    public bool Demarrer(string declenchement, bool envoyerRapports, CancellationToken arret, string perimetre = Perimetres.Tous)
    {
        if (!Perimetres.Liste.Contains(perimetre)) perimetre = Perimetres.Tous;
        if (Interlocked.CompareExchange(ref _enCours, 1, 0) != 0) return false;
        lock (_verrouEtapes) _etapes.Clear();
        if (perimetre != Perimetres.Tous) declenchement += " (" + Perimetres.Libelle(perimetre) + ")";
        Noter("Audit démarré (" + declenchement + ")");
        _ = Task.Run(async () =>
        {
            try { await ExecuterAsync(declenchement, envoyerRapports, arret, perimetre); }
            catch (Exception e) { _log.LogError(e, Traducteur.Log("Echec de l'audit")); }
            finally { Etape = null; Volatile.Write(ref _enCours, 0); }
        });
        return true;
    }

    /// <summary>Actualisation d'un seul serveur lu a distance (compte du serveur), sans toucher aux domaines. Faux si un audit est en cours.</summary>
    public bool DemarrerServeur(ServeurFichiers serveur, string auteur, CancellationToken arret)
    {
        if (Interlocked.CompareExchange(ref _enCours, 1, 0) != 0) return false;
        lock (_verrouEtapes) _etapes.Clear();
        Noter($"Actualisation de « {serveur.Nom} » ({auteur})");
        _ = Task.Run(async () =>
        {
            var ex = new Execution { Declenchement = "Actualisation" };
            try
            {
                _db.Executions.Insert(ex);
                if (_db.Serveurs.FindById(serveur.Id) is { } s)
                {
                    s.ScanEtat = EtatsScan.EnCours; s.ScanDemandeLe = DateTime.UtcNow; s.ScanDebutLe = DateTime.UtcNow; s.ScanDemandePar = auteur; s.ScanMessage = "";
                    _db.Serveurs.Update(s);
                    var ok = await AuditerServeurAsync(s, ex, _db.Comptes.FindAll().ToDictionary(c => c.Id), "Actualisation", arret);
                    ex.Statut = ok ? "Terminé" : "Échec";
                }
                else ex.Statut = "Rien à auditer";
            }
            catch (Exception e) { _log.LogError(e, Traducteur.Log("Echec de l'actualisation")); ex.Statut = "Échec"; }
            finally
            {
                ex.Fin = DateTime.UtcNow; _db.Executions.Update(ex);
                Noter("Actualisation terminée : " + ex.Statut);
                Etape = null; Volatile.Write(ref _enCours, 0);
            }
        });
        return true;
    }

    private async Task<bool> AuditerServeurAsync(ServeurFichiers s, Execution ex, Dictionary<LiteDB.ObjectId, CompteService> comptes, string declenchement, CancellationToken ct)
    {
        Etape = $"Serveur « {s.Nom} »";
        Noter($"« {s.Nom} » : analyse des permissions NTFS");
        s.ScanEtat = EtatsScan.EnCours; s.ScanDebutLe ??= DateTime.UtcNow;
        try
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Audit NTFS disponible uniquement sur Windows.");
            var cred = Identifiants(s.CompteServiceId, comptes, s.Nom);
            var domaines = _db.Domaines.FindAll().ToList();
            string? NetBIOS(string dom) => domaines.FirstOrDefault(x => x.Nom.Equals(dom, StringComparison.OrdinalIgnoreCase))?.NomNetBIOS;
#pragma warning disable CA1416 // garde OperatingSystem.IsWindows() juste au-dessus
            var r = await Task.Run(() => CollecteNTFS.AvecIdentifiants(cred, () => CollecteNTFS.Collecter(s, NetBIOS, ct)), ct);
#pragma warning restore CA1416
            var mesure = EnregistrementNtfs.Enregistrer(_db, s, r, declenchement);
            ex.Messages.AddRange(r.Messages);
            ex.Messages.Add($"« {s.Nom} » : {mesure.Anomalies} anomalie(s) sur {mesure.Total} permissions explicites, {r.Dossiers} dossiers analysés.");
            Noter($"« {s.Nom} » : terminé, {r.Dossiers} dossiers analysés, {mesure.Anomalies} anomalie(s)");
            Fin(s, EtatsScan.Termine, $"{mesure.Anomalies} anomalie(s), {r.Dossiers} dossiers analysés.");
            return true;
        }
        catch (OperationCanceledException) { Fin(s, EtatsScan.Echec, "Interrompu."); throw; }
        catch (Exception e)
        {
            ex.Messages.Add($"ÉCHEC « {s.Nom} » : {Message(e)}");
            Noter($"ÉCHEC « {s.Nom} » : {Message(e)}");
            _log.LogWarning(e, Traducteur.Log("Audit du serveur {Serveur}"), s.Nom);
            Fin(s, EtatsScan.Echec, Message(e));
            return false;
        }
    }

    private void Fin(ServeurFichiers s, string etat, string message)
    {
        if (_db.Serveurs.FindById(s.Id) is not { } x) return;
        x.ScanEtat = etat; x.ScanFinLe = DateTime.UtcNow; x.ScanMessage = message; x.ScanDebutLe = s.ScanDebutLe ?? x.ScanDebutLe;
        _db.Serveurs.Update(x);
    }

    private async Task ExecuterAsync(string declenchement, bool envoyerRapports, CancellationToken ct, string perimetre = Perimetres.Tous)
    {
        var tous = perimetre == Perimetres.Tous;
        bool Inclus(string x) => tous || perimetre == x;
        var p = _db.LireParametres();
        var jour = DateTime.Today;
        var ex = new Execution { Declenchement = declenchement };
        _db.Executions.Insert(ex);
        _journal.Ecrire("Audit démarré", declenchement, Auteur);
        var comptes = _db.Comptes.FindAll().ToDictionary(c => c.Id);
        // Comptes cites dans les droits des serveurs de fichiers : relus dans chaque domaine audite (noms des SID, membres des groupes).
        var comptesNtfs = _db.Dossiers.FindAll().SelectMany(x => x.Aces).Select(a => a.Compte).Where(c => c.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToList();
        var echecs = 0;
        var cibles = 0;
        var demandes = 0;

        foreach (var d0 in _db.Domaines.Find(x => x.Actif).OrderBy(x => x.Nom).ToList())
        {
            // Audit partiel : copie du domaine limitee aux collectes demandees ; les donnees des autres categories restent intactes.
            var d = LiteDB.BsonMapper.Global.ToObject<DomaineAD>(LiteDB.BsonMapper.Global.ToDocument(d0));
            d.AuditComptes = d0.AuditComptes && Inclus(Perimetres.Utilisateurs);
            d.AuditOrdinateurs = d0.AuditOrdinateurs && Inclus(Perimetres.Ordinateurs);
            if (!d.AuditComptes && !d.AuditOrdinateurs) continue;
            cibles++;
            Etape = $"Domaine « {d.Nom} »";
            try
            {
                var cred = Identifiants(d.CompteServiceId, comptes, d.Nom);
                var r = await Task.Run(() => _ad.Collecter(d, cred, p, jour, ct, t => Noter($"« {d.Nom} » : {t}"), comptesNtfs), ct);
                Noter($"« {d.Nom} » : enregistrement des résultats");
                if (r.Utilisateurs is not null) Enregistrer(r.Utilisateurs, r.Anomalies);
                if (r.Ordinateurs is not null) Enregistrer(r.Ordinateurs, r.Anomalies);
                if (r.Postes is not null)
                {
                    var nom = d.Nom;
                    _db.Postes.DeleteMany(x => x.Cible == nom);
                    var postes = r.Postes.Take(100000).ToList();
                    if (postes.Count > 0) _db.Postes.InsertBulk(postes);
                    ArchivesAudit.Archiver(_db, CategoriesArchive.Parc, nom, postes);
                }
                if (r.Comptes is not null)
                {
                    var nom = d.Nom;
                    _db.Utilisateurs.DeleteMany(x => x.Cible == nom);
                    var comptesAd = r.Comptes.Take(200000).ToList();
                    if (comptesAd.Count > 0) _db.Utilisateurs.InsertBulk(comptesAd);
                    ArchivesAudit.Archiver(_db, CategoriesArchive.Utilisateurs, nom, comptesAd);
                }
                ex.Messages.AddRange(r.Messages);
                if (r.Utilisateurs is { } u) ex.Messages.Add($"« {d.Nom} » : {u.Anomalies} anomalie(s) sur {u.Total} comptes utilisateurs.");
                if (r.Ordinateurs is { } o) ex.Messages.Add($"« {d.Nom} » : {o.Anomalies} anomalie(s) sur {o.Total} ordinateurs.");
                if (r.ComptesNtfs is not null)
                {
                    var nom = d.Nom;
                    _db.ComptesNtfs.DeleteMany(x => x.Domaine == nom);
                    foreach (var c in r.ComptesNtfs.DistinctBy(c => c.Id)) _db.ComptesNtfs.Upsert(c);
                }
                var maj = false;
                if (r.NetBIOS is not null && r.NetBIOS != d0.NomNetBIOS) { d0.NomNetBIOS = r.NetBIOS; maj = true; }
                if (r.Sid is not null && r.Sid != d0.Sid) { d0.Sid = r.Sid; maj = true; }
                if (maj) _db.Domaines.Update(d0);
                Noter($"« {d.Nom} » : terminé" + (r.Utilisateurs is { } u2 ? $", {u2.Anomalies} anomalie(s) comptes" : "") + (r.Ordinateurs is { } o2 ? $", {o2.Anomalies} anomalie(s) ordinateurs" : ""));
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception e)
            {
                echecs++;
                ex.Messages.Add($"ÉCHEC « {d.Nom} » : {Message(e)}");
                Noter($"ÉCHEC « {d.Nom} » : {Message(e)}");
                _log.LogWarning(e, Traducteur.Log("Audit du domaine {Domaine}"), d.Nom);
            }
            _db.Executions.Update(ex);
        }

        if (perimetre == Perimetres.Entra && !(p.AuditEntraActif && p.AuditEntraClientId != ""))
            ex.Messages.Add("Audit Entra ID non configuré ou désactivé (Configuration > Microsoft Entra ID).");
        if (Inclus(Perimetres.Entra) && p.AuditEntraActif && p.AuditEntraClientId != "")
        {
            cibles++;
            if (!await AuditerEntraAsync(p, ex, jour, ct)) echecs++;
            _db.Executions.Update(ex);
        }

        foreach (var s in _db.Serveurs.Find(x => x.Actif).OrderBy(x => x.Nom).ToList())
        {
            if (!Inclus(Perimetres.Fichiers)) break;
            // Serveur equipe de l'agent local : ses resultats arrivent directement (tache planifiee sur le serveur).
            // Audit « serveurs de fichiers » lance a la main : actualisation demandee a l'agent (memes limites que le bouton Actualiser).
            if (s.AgentActif)
            {
                if (perimetre == Perimetres.Fichiers)
                {
                    var dem = _agents.Demander(s, Auteur);
                    if (dem.Acceptee) demandes++;
                    ex.Messages.Add($"« {s.Nom} » : {dem.Message}");
                    Noter($"« {s.Nom} » : {dem.Message}");
                }
                continue;
            }
            if (s.CompteServiceId is null) { ex.Messages.Add($"« {s.Nom} » : en attente de l'installation de l'agent."); continue; }
            cibles++;
            if (!await AuditerServeurAsync(s, ex, comptes, "Audit", ct)) echecs++;
            _db.Executions.Update(ex);
        }

        ex.Fin = DateTime.UtcNow;
        ex.Statut = cibles == 0 && demandes > 0 ? "Actualisations demandées" : cibles == 0 ? "Rien à auditer" : echecs == 0 ? "Terminé" : echecs == cibles ? "Échec" : "Terminé avec erreurs";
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
            catch (Exception e) { _log.LogWarning(e, Traducteur.Log("Envoi des rapports")); _journal.Ecrire("Échec de l'envoi des rapports", e.Message, Auteur); }
        }
    }

    /// <summary>Audit du locataire Entra ID (apres les domaines : les comptes AD du jour servent a reperer les ecarts).</summary>
    private async Task<bool> AuditerEntraAsync(Parametres p, Execution ex, DateTime jour, CancellationToken ct)
    {
        var nom = p.AuditEntraNom == "" ? "Entra ID" : p.AuditEntraNom;
        Etape = $"Entra ID « {nom} »";
        try
        {
            var r = await _entra.CollecterAsync(p, _db.Utilisateurs.FindAll().ToList(), jour, t => Noter($"« {nom} » (Entra ID) : {t}"), ct);
            Noter($"« {nom} » (Entra ID) : enregistrement des résultats");
            Enregistrer(r.Mesure, r.Anomalies);
            _db.ComptesEntra.DeleteMany(x => x.Cible == r.Nom);
            if (r.Comptes.Count > 0) _db.ComptesEntra.InsertBulk(r.Comptes);
            ArchivesAudit.Archiver(_db, CategoriesArchive.Entra, r.Nom, r.Comptes);
            var q = _db.LireParametres();
            q.AuditEntraConnexionsDisponibles = r.ConnexionsDisponibles;
            q.AuditEntraMfaDisponible = r.MfaDisponible;
            q.AuditEntraLicencesDisponibles = r.LicencesDisponibles;
            q.AuditEntraTypesBoiteDisponibles = r.TypesBoiteDisponibles;
            _db.EnregistrerParametres(q);
            ex.Messages.AddRange(r.Messages);
            Noter($"« {nom} » (Entra ID) : terminé, {r.Mesure.Anomalies} anomalie(s)");
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            var m = CollecteEntra.Diagnostic(e);
            ex.Messages.Add($"ÉCHEC « {nom} » (Entra ID) : {m}");
            Noter($"ÉCHEC « {nom} » (Entra ID) : {m}");
            _log.LogWarning(e, Traducteur.Log("Audit Entra ID"));
            return false;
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
