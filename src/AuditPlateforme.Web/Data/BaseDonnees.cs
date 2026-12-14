using LiteDB;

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
        Domaines.EnsureIndex(x => x.Nom, unique: true);
        Serveurs.EnsureIndex(x => x.Nom, unique: true);
        Comptes.EnsureIndex(x => x.Libelle, unique: true);
        Mesures.EnsureIndex(x => x.Jour);
        Anomalies.EnsureIndex(x => x.Cible);
        Postes.EnsureIndex(x => x.Cible);
        Utilisateurs.EnsureIndex(x => x.Cible);
        Executions.EnsureIndex(x => x.Debut);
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
