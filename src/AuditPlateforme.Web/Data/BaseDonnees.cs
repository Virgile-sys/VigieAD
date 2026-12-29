using LiteDB;
using AuditPlateforme.Web.Services;

namespace AuditPlateforme.Web.Data;

/// <summary>
/// Acces a la base LiteDB (un seul fichier, aucun serveur).
/// Mode "shared" : le service d'audit (etape 2) pourra ouvrir le meme fichier.
/// </summary>
public sealed class BaseDonnees : IDisposable
{
    private readonly LiteDatabase _db;

    public BaseDonnees(CheminsApplication chemins)
    {
        var cs = new ConnectionString
        {
            Filename = Path.Combine(chemins.Donnees, "audit.db"),
            Connection = ConnectionType.Shared,
        };
        _db = new LiteDatabase(cs, new BsonMapper { EmptyStringToNull = false });

        Evenements.EnsureIndex(x => x.Date);
        Archives.EnsureIndex(x => x.Categorie);
        Domaines.EnsureIndex(x => x.Nom, unique: true);
        Serveurs.EnsureIndex(x => x.Nom, unique: true);
        Comptes.EnsureIndex(x => x.Libelle, unique: true);
        Mesures.EnsureIndex(x => x.Jour);
        Anomalies.EnsureIndex(x => x.Cible);
        Postes.EnsureIndex(x => x.Cible);
        Utilisateurs.EnsureIndex(x => x.Cible);
        Executions.EnsureIndex(x => x.Debut);
        Dossiers.EnsureIndex(x => x.Serveur);
        ComptesNtfs.EnsureIndex(x => x.Domaine);
    }

    /// <summary>Nombre d'entrees du journal et place occupee (taille BSON cumulee des documents, hors index).</summary>
    public (int Entrees, long Octets) TailleJournal() => TailleCollections(TimeSpan.Zero, "journal");

    private readonly Dictionary<string, (DateTime Le, int N, long Octets)> _tailles = new();

    /// <summary>Enregistrements et place occupee (taille BSON des documents, hors index) de collections, mis en cache (parcours complet).</summary>
    public (int Entrees, long Octets) TailleCollections(TimeSpan cache, params string[] noms)
    {
        var cle = string.Join(',', noms);
        lock (_tailles) if (cache > TimeSpan.Zero && _tailles.TryGetValue(cle, out var c) && DateTime.UtcNow - c.Le < cache) return (c.N, c.Octets);
        long octets = 0; var n = 0;
        foreach (var nom in noms)
            foreach (var d in _db.GetCollection(nom).FindAll()) { octets += BsonSerializer.Serialize(d).Length; n++; }
        lock (_tailles) _tailles[cle] = (DateTime.UtcNow, n, octets);
        return (n, octets);
    }

    /// <summary>Supprime les mesures quotidiennes (historique des courbes et comparaisons) plus anciennes que la conservation.</summary>
    public int PurgerMesures(int jours)
    {
        if (jours <= 0) return 0;
        var limite = DateTime.Today.AddDays(-jours);
        lock (_tailles) _tailles.Clear();
        return Mesures.DeleteMany(m => m.Jour < limite);
    }

    /// <summary>Taille du fichier de base (toutes collections).</summary>
    public long TailleFichier(string dossier) { var f = new FileInfo(Path.Combine(dossier, "audit.db")); return f.Exists ? f.Length : 0; }

    /// <summary>Applique la conservation du journal : entrees plus anciennes que la limite, puis au-dela du nombre maximal (les plus anciennes).</summary>
    public int PurgerJournal(int jours, int max)
    {
        var supprimees = 0;
        if (jours > 0) { var limite = DateTime.UtcNow.AddDays(-jours); supprimees += Evenements.DeleteMany(e => e.Date < limite); }
        if (max > 0)
        {
            var total = Evenements.Count();
            if (total > max)
            {
                var seuil = Evenements.Query().OrderByDescending(e => e.Date).Skip(max).Limit(1).FirstOrDefault()?.Date;
                if (seuil is { } d) supprimees += Evenements.DeleteMany(e => e.Date <= d);
            }
        }
        return supprimees;
    }

    /// <summary>
    /// Copie coherente de la base dans un nouveau fichier : chaque collection est relue puis reecrite (pas de copie brute
    /// du fichier pendant une ecriture). Les secrets y restent chiffres (Data Protection / DPAPI machine).
    /// </summary>
    public void Sauvegarder(string fichier)
    {
        var temporaire = fichier + ".tmp";
        if (File.Exists(temporaire)) File.Delete(temporaire);
        using (var cible = new LiteDatabase(new ConnectionString { Filename = temporaire, Connection = ConnectionType.Direct }))
        {
            foreach (var nom in _db.GetCollectionNames().ToList())
            {
                var source = _db.GetCollection(nom);
                var destination = cible.GetCollection(nom);
                foreach (var lot in source.FindAll().Chunk(1000)) destination.InsertBulk(lot);
                foreach (var index in _db.GetCollection("$indexes").Find(Query.EQ("collection", nom)))
                {
                    var n = index["name"].AsString;
                    if (n != "_id") destination.EnsureIndex(n, BsonExpression.Create(index["expression"].AsString), index["unique"].AsBoolean);
                }
            }
            cible.Checkpoint();
        }
        File.Move(temporaire, fichier, overwrite: true);
    }

    public ILiteCollection<Parametres> ParametresCol => _db.GetCollection<Parametres>("parametres");
    public ILiteCollection<CompteService> Comptes => _db.GetCollection<CompteService>("comptes");
    public ILiteCollection<DomaineAD> Domaines => _db.GetCollection<DomaineAD>("domaines");
    public ILiteCollection<ServeurFichiers> Serveurs => _db.GetCollection<ServeurFichiers>("serveurs");
    public ILiteCollection<Messagerie> MessagerieCol => _db.GetCollection<Messagerie>("messagerie");
    public ILiteCollection<EvenementJournal> Evenements => _db.GetCollection<EvenementJournal>("journal");
    public ILiteCollection<Mesure> Mesures => _db.GetCollection<Mesure>("mesures");
    public ILiteCollection<Anomalie> Anomalies => _db.GetCollection<Anomalie>("anomalies");
    public ILiteCollection<Poste> Postes => _db.GetCollection<Poste>("postes");
    public ILiteCollection<CompteUtilisateur> Utilisateurs => _db.GetCollection<CompteUtilisateur>("utilisateurs");
    public ILiteCollection<Execution> Executions => _db.GetCollection<Execution>("executions");
    public ILiteCollection<DossierNtfs> Dossiers => _db.GetCollection<DossierNtfs>("dossiers");
    public ILiteCollection<ScanNtfs> ScansNtfs => _db.GetCollection<ScanNtfs>("scansntfs");
    public ILiteCollection<CompteNtfs> ComptesNtfs => _db.GetCollection<CompteNtfs>("comptesntfs");
    public ILiteCollection<CompteEntra> ComptesEntra => _db.GetCollection<CompteEntra>("comptesentra");
    public ILiteCollection<ArchiveAudit> Archives => _db.GetCollection<ArchiveAudit>("archives");
    /// <summary>Contenu des archives (fichiers decoupes en blocs : un audit peut depasser la taille maximale d'un document).</summary>
    public ILiteStorage<string> Fichiers => _db.FileStorage;
    public BsonMapper Mapper => _db.Mapper;
    public void ViderCacheTailles() { lock (_tailles) _tailles.Clear(); }

    // ---------- Export des logs
    public ILiteCollection<DestinationLogs> DestinationsLogs => _db.GetCollection<DestinationLogs>("destinationslogs");
    public ILiteCollection<EtatExportLogs> EtatsExport => _db.GetCollection<EtatExportLogs>("etatsexportlogs");
    public ILiteCollection<LogEnAttente> LogsEnAttente => _db.GetCollection<LogEnAttente>("logsenattente");
    private readonly object _verrouExport = new();
    public event Action? EvenementAjoute;

    public DestinationLogs? LireDestinationLogs(string id)
    {
        var d = DestinationsLogs.FindById(id);
        // LiteDB peut rendre null pour une chaine vide.
        if (d is not null) { d.Hote ??= ""; d.EnTeteNom ??= ""; d.Empreinte ??= ""; d.Transport ??= ""; }
        return d;
    }

    /// <summary>SEUL point d'ecriture du journal : ajoute aussi l'entree a la file d'export si une destination est active.</summary>
    public void AjouterEvenement(EvenementJournal e)
    {
        var enFile = false;
        // La file d'abord : une coupure entre les deux ecritures laisse une entree exportee en trop, jamais une entree manquante.
        // Un probleme d'export n'empeche jamais d'ecrire le journal.
        try
        {
            var actives = DestinationsLogs.Find(d => d.Active).Select(d => d.Id).ToList();
            if (actives.Count > 0) { LogsEnAttente.Insert(new LogEnAttente { Evenement = e, Reste = actives }); enFile = true; }
        }
        catch (Exception ex) when (ex is LiteException or IOException) { }
        Evenements.Insert(e);
        if (enFile) EvenementAjoute?.Invoke();
    }

    public void RetirerLogEnAttente(ObjectId id, string destination)
    {
        lock (_verrouExport)
        {
            if (LogsEnAttente.FindById(id) is not { } x) return;
            x.Reste.Remove(destination);
            if (x.Reste.Count == 0) LogsEnAttente.Delete(id); else LogsEnAttente.Update(x);
        }
    }

    public void ModifierEtatExport(string id, Action<EtatExportLogs> modifier)
    {
        lock (_verrouExport)
        {
            var s = EtatsExport.FindById(id) ?? new EtatExportLogs { Id = id };
            modifier(s);
            EtatsExport.Upsert(s);
        }
    }

    public Parametres LireParametres() => ParametresCol.FindById(1) ?? new Parametres();
    public void EnregistrerParametres(Parametres p) { p.Id = 1; ParametresCol.Upsert(p); }

    public Messagerie LireMessagerie()
    {
        var m = MessagerieCol.FindById(1) ?? new Messagerie();
        // Les versions precedentes stockaient les chaines vides en null.
        m.Expediteur ??= ""; m.ServeurSmtp ??= ""; m.Identifiant ??= "";
        if (!ModesEnvoi.Valide(m.Mode)) m.Mode = ModesEnvoi.Microsoft365;
        m.Abonnes ??= new(); m.Destinataires ??= new();
        if (m.Destinataires.Count > 0 && m.Abonnes.Count == 0)
        {
            // Migration v0.1 : chaque ancien destinataire recoit le rapport quotidien.
            m.Abonnes = m.Destinataires.Select(d => new Abonne { Adresse = d }).ToList();
            m.Destinataires = new();
            if (MessagerieCol.FindById(1) is not null) { m.Mode = ModesEnvoi.Smtp; EnregistrerMessagerie(m); }
        }
        foreach (var a in m.Abonnes) if (string.IsNullOrEmpty(a.Id)) a.Id = Guid.NewGuid().ToString("N");
        if (!m.PiecesParDestinataire)
        {
            // Migration v1.1.1 : les pieces jointes se choisissent par destinataire ; chacun garde ce qu'il recevait.
            foreach (var a in m.Abonnes) { a.JoindreOrdinateurs = m.JoindreParc; a.JoindreUtilisateurs = m.JoindreUtilisateurs; a.JoindreServeursFichiers = m.JoindreServeursFichiers; }
            m.JoindreParc = m.JoindreUtilisateurs = m.JoindreServeursFichiers = false;
            m.PiecesParDestinataire = true;
            if (MessagerieCol.FindById(1) is not null) EnregistrerMessagerie(m);
        }
        return m;
    }
    public void EnregistrerMessagerie(Messagerie m) { m.Id = 1; MessagerieCol.Upsert(m); }

    public bool BeginTrans() => _db.BeginTrans();
    public bool Commit() => _db.Commit();
    public bool Rollback() => _db.Rollback();

    public void Dispose() => _db.Dispose();
}

/// <summary>Emplacements sur disque, relatifs au dossier d'installation (portabilite).</summary>
public sealed class CheminsApplication
{
    public string Racine { get; }
    public string Donnees { get; }
    public string Cles { get; }

    public CheminsApplication(IWebHostEnvironment env, IConfiguration config)
    {
        // Par defaut : <installation>\Site (application) et <installation>\Donnees.
        var configure = config["AuditPlateforme:DossierDonnees"];
        Donnees = string.IsNullOrWhiteSpace(configure)
            ? Path.GetFullPath(Path.Combine(env.ContentRootPath, "..", "Donnees"))
            : Path.GetFullPath(configure);
        Racine = Path.GetFullPath(Path.Combine(Donnees, ".."));
        Cles = Path.Combine(Donnees, "Cles");
        Directory.CreateDirectory(Donnees);
        Directory.CreateDirectory(Cles);
    }

    /// <summary>Fichier deposable par un administrateur pour relancer l'assistant (secours SSO).</summary>
    public string FichierReconfiguration => Path.Combine(Donnees, "RECONFIGURER");

    /// <summary>Scripts executes par SYSTEM (cree par l'installateur, lecture seule pour le site).</summary>
    public string Outils => Path.Combine(Racine, "Outils");
    /// <summary>Etat ecrit par la tache de renouvellement du certificat HTTPS.</summary>
    public string FichierEtatCertificat => Path.Combine(Outils, "certificat-etat.json");
}
