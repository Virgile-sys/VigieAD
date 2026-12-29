using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuditPlateforme.Web.Data;
using ObjectId = LiteDB.ObjectId;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Export / import de toute la configuration dans un fichier chiffre par une phrase secrete.
/// C'est ce fichier qui permet de deplacer la plateforme d'un serveur a un autre :
/// les cles Data Protection, elles, sont liees a la machine (DPAPI) et ne voyagent pas.
///
/// Chiffrement : AES-256-GCM, cle derivee par PBKDF2-HMAC-SHA256 (600 000 iterations, sel aleatoire).
/// </summary>
public sealed class Sauvegarde
{
    public const int LongueurMinPhrase = 12;
    private const int Iterations = 600_000;
    private const string Format = "AuditPlateforme-configuration";

    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;

    public Sauvegarde(BaseDonnees db, ProtecteurSecrets secrets) { _db = db; _secrets = secrets; }

    // ---------- Modele du fichier (secrets en clair, uniquement en memoire avant chiffrement)
    private sealed class Contenu
    {
        public int Version { get; set; } = 1;
        public DateTime ExporteLe { get; set; }
        public string NomOrganisation { get; set; } = "";
        public bool InclutConnexionMicrosoft { get; set; }
        public string? EntraTenantId { get; set; }
        public string? EntraClientId { get; set; }
        public string? EntraClientSecret { get; set; }
        public string? GroupeAutoriseId { get; set; }
        public string? EntraCertificatPfx { get; set; }
        public DateTime? EntraCertificatExpiration { get; set; }
        public string? EntraApplicationObjetId { get; set; }
        public string? EntraServicePrincipalId { get; set; }
        // Audit Entra ID (application d'audit : seulement avec la connexion Microsoft, car le certificat est un secret).
        public bool AuditEntraActif { get; set; }
        public string? AuditEntraTenantId { get; set; }
        public string? AuditEntraClientId { get; set; }
        public string? AuditEntraApplicationObjetId { get; set; }
        public string? AuditEntraNom { get; set; }
        public string? AuditEntraCertificatPfx { get; set; }
        public DateTime? AuditEntraCertificatExpiration { get; set; }
        public List<string> AuditEntraComptesUrgence { get; set; } = new();
        public string HeureAudit { get; set; } = "02:00";
        public string LangueDefaut { get; set; } = "en";
        public string AdresseSite { get; set; } = "";
        public string CertAutorite { get; set; } = "";
        public string CertModele { get; set; } = "";
        public List<string> CertNoms { get; set; } = new();
        public bool RolesActifs { get; set; }
        public string? RoleAdministrateurId { get; set; }
        public string? RoleLecteurId { get; set; }
        public int JoursInactif { get; set; }
        public int JoursObsolete { get; set; }
        public int OrdinateursJoursCritique { get; set; } = 365;
        // Criticites (v0.9.9+) ; absents d'un ancien fichier = valeurs par defaut.
        public int? ComptesJoursInactif { get; set; }
        public int? ComptesJoursObsolete { get; set; }
        public int ComptesJoursCritique { get; set; } = 365;
        public bool ComptesIgnorerMdpNExpireJamais { get; set; }
        public bool ComptesIgnorerAgeMdpServices { get; set; }
        public List<string> OusAdministrateurs { get; set; } = new();
        public List<string> OusServices { get; set; } = new();
        public List<string> OusUtilisateurs { get; set; } = new();
        public List<RegleSysteme> ReglesOrdinateurs { get; set; } = new();
        public List<string> OusPostes { get; set; } = new();
        public List<string> OusServeurs { get; set; } = new();
        public List<CompteExport> Comptes { get; set; } = new();
        public List<DomaineExport> Domaines { get; set; } = new();
        public List<ServeurExport> Serveurs { get; set; } = new();
        public MessagerieExport Messagerie { get; set; } = new();
        // Conservation et export des logs (v1.5+) ; absents d'un ancien fichier = reglages actuels conserves.
        public int? JournalJours { get; set; }
        public int? JournalMaxEntrees { get; set; }
        public int? MesuresJours { get; set; }
        public Dictionary<string, ReglageArchive>? Archives { get; set; }
        public List<DestinationLogsExport>? ExportLogs { get; set; }
    }
    private sealed class DestinationLogsExport { public string Id { get; set; } = ""; public string Hote { get; set; } = ""; public int Port { get; set; } public string Transport { get; set; } = ""; public string EnTeteNom { get; set; } = ""; public string? EnTeteValeur { get; set; } public string Empreinte { get; set; } = ""; public int Facilite { get; set; } = 13; }
    private sealed class CompteExport { public string Ref { get; set; } = ""; public string Libelle { get; set; } = ""; public string Identifiant { get; set; } = ""; public string? MotDePasse { get; set; } public string Description { get; set; } = ""; }
    private sealed class DomaineExport { public string Nom { get; set; } = ""; public string ControleurDomaine { get; set; } = ""; public string? CompteRef { get; set; } public bool AuditComptes { get; set; } public bool AuditOrdinateurs { get; set; } public bool Actif { get; set; } }
    private sealed class ServeurExport { public string Nom { get; set; } = ""; public List<string> Chemins { get; set; } = new(); public string DomaineConforme { get; set; } = ""; public List<string> DomainesToleres { get; set; } = new(); public string? CompteRef { get; set; } public bool Actif { get; set; } public bool PartagesAuto { get; set; } public List<string> Exclusions { get; set; } = new(); public string HeureScan { get; set; } = ""; }
    private sealed class MessagerieExport { public bool Active { get; set; } public string ServeurSmtp { get; set; } = ""; public int Port { get; set; } public string Expediteur { get; set; } = ""; public string Identifiant { get; set; } = ""; public string? MotDePasse { get; set; } public List<string> Destinataires { get; set; } = new(); public string Mode { get; set; } = ModesEnvoi.Smtp; public List<AbonneExport> Abonnes { get; set; } = new(); public bool JoindreParc { get; set; } public bool JoindreUtilisateurs { get; set; } public bool JoindreServeursFichiers { get; set; } public bool PiecesParDestinataire { get; set; } public bool RevocationTolerante { get; set; } }
    private sealed class AbonneExport { public string Adresse { get; set; } = ""; public string Frequence { get; set; } = ""; public bool JoindreUtilisateurs { get; set; } public bool JoindreOrdinateurs { get; set; } public bool JoindreServeursFichiers { get; set; } public bool JoindreEntra { get; set; } }

    private sealed class Enveloppe
    {
        public string Format { get; set; } = "";
        public int Version { get; set; }
        public string Kdf { get; set; } = "";
        public int Iterations { get; set; }
        public string Sel { get; set; } = "";
        public string Nonce { get; set; } = "";
        public string Tag { get; set; } = "";
        public string Donnees { get; set; } = "";
    }

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public byte[] Exporter(string phrase, bool inclureConnexionMicrosoft)
    {
        if (phrase.Length < LongueurMinPhrase) throw new ArgumentException("Phrase secrète trop courte.");

        var p = _db.LireParametres();
        var m = _db.LireMessagerie();
        // Sans connexion Microsoft configuree, rien a inclure (sinon le fichier serait refuse a l'import).
        inclureConnexionMicrosoft = inclureConnexionMicrosoft && Valider.Guid(p.EntraTenantId) && Valider.Guid(p.EntraClientId)
            && (p.EntraClientSecretProtege is not null || p.EntraCertificatProtege is not null);
        var c = new Contenu
        {
            ExporteLe = DateTime.UtcNow,
            NomOrganisation = p.NomOrganisation,
            InclutConnexionMicrosoft = inclureConnexionMicrosoft,
            HeureAudit = p.HeureAudit,
            LangueDefaut = p.LangueDefaut,
            AdresseSite = p.AdresseSite,
            CertAutorite = p.CertAutorite,
            CertModele = p.CertModele,
            CertNoms = p.CertNoms.ToList(),
            JoursInactif = p.JoursInactif,
            JoursObsolete = p.JoursObsolete, OrdinateursJoursCritique = p.OrdinateursJoursCritique,
            ComptesJoursInactif = p.ComptesJoursInactif, ComptesJoursObsolete = p.ComptesJoursObsolete, ComptesJoursCritique = p.ComptesJoursCritique, ComptesIgnorerMdpNExpireJamais = p.ComptesIgnorerMdpNExpireJamais, ComptesIgnorerAgeMdpServices = p.ComptesIgnorerAgeMdpServices,
            AuditEntraComptesUrgence = p.AuditEntraComptesUrgence.ToList(),
            OusAdministrateurs = p.OusAdministrateurs.ToList(), OusServices = p.OusServices.ToList(), OusUtilisateurs = p.OusUtilisateurs.ToList(),
            ReglesOrdinateurs = p.ReglesOrdinateurs.ToList(), OusPostes = p.OusPostes.ToList(), OusServeurs = p.OusServeurs.ToList(),
            Comptes = _db.Comptes.FindAll().Select(x => new CompteExport
            {
                Ref = x.Id.ToString(), Libelle = x.Libelle, Identifiant = x.Identifiant,
                MotDePasse = _secrets.Lire(x.MotDePasseProtege), Description = x.Description,
            }).ToList(),
            Domaines = _db.Domaines.FindAll().Select(x => new DomaineExport
            {
                Nom = x.Nom, ControleurDomaine = x.ControleurDomaine, CompteRef = x.CompteServiceId?.ToString(),
                AuditComptes = x.AuditComptes, AuditOrdinateurs = x.AuditOrdinateurs, Actif = x.Actif,
            }).ToList(),
            Serveurs = _db.Serveurs.FindAll().Select(x => new ServeurExport
            {
                Nom = x.Nom, Chemins = x.Chemins, DomaineConforme = x.DomaineConforme,
                DomainesToleres = x.DomainesToleres, CompteRef = x.CompteServiceId?.ToString(), Actif = x.Actif,
                PartagesAuto = x.PartagesAuto, Exclusions = x.Exclusions, HeureScan = x.HeureScan,
            }).ToList(),
            Messagerie = new MessagerieExport
            {
                Active = m.Active, ServeurSmtp = m.ServeurSmtp, Port = m.Port, Expediteur = m.Expediteur,
                Identifiant = m.Identifiant, MotDePasse = _secrets.Lire(m.MotDePasseProtege), Mode = m.Mode,
                Abonnes = m.Abonnes.Select(a => new AbonneExport { Adresse = a.Adresse, Frequence = a.Frequence, JoindreUtilisateurs = a.JoindreUtilisateurs, JoindreOrdinateurs = a.JoindreOrdinateurs, JoindreServeursFichiers = a.JoindreServeursFichiers, JoindreEntra = a.JoindreEntra }).ToList(),
                PiecesParDestinataire = m.PiecesParDestinataire,
                JoindreParc = m.JoindreParc, JoindreUtilisateurs = m.JoindreUtilisateurs, JoindreServeursFichiers = m.JoindreServeursFichiers, RevocationTolerante = m.RevocationTolerante,
            },
            JournalJours = p.JournalJours, JournalMaxEntrees = p.JournalMaxEntrees, MesuresJours = p.MesuresJours, Archives = p.Archives,
            // La valeur de l'en-tete est un secret : exportee comme le mot de passe SMTP (fichier chiffre par la phrase secrete).
            ExportLogs = _db.DestinationsLogs.FindAll().Select(d => new DestinationLogsExport { Id = d.Id, Hote = d.Hote ?? "", Port = d.Port, Transport = d.Transport ?? "", EnTeteNom = d.EnTeteNom ?? "", EnTeteValeur = _secrets.Lire(d.EnTeteValeurProtegee), Empreinte = d.Empreinte ?? "", Facilite = d.Facilite }).ToList(),
        };
        if (inclureConnexionMicrosoft)
        {
            c.EntraTenantId = p.EntraTenantId;
            c.EntraClientId = p.EntraClientId;
            c.EntraClientSecret = _secrets.Lire(p.EntraClientSecretProtege);
            c.GroupeAutoriseId = p.GroupeAutoriseId;
            c.EntraCertificatPfx = _secrets.Lire(p.EntraCertificatProtege);
            c.EntraCertificatExpiration = p.EntraCertificatExpiration;
            c.EntraApplicationObjetId = p.EntraApplicationObjetId;
            c.EntraServicePrincipalId = p.EntraServicePrincipalId;
            c.RolesActifs = p.RolesActifs;
            c.RoleAdministrateurId = p.RoleAdministrateurId;
            c.RoleLecteurId = p.RoleLecteurId;
            if (p.AuditEntraClientId != "" && p.AuditEntraCertificatProtege is not null)
            {
                c.AuditEntraActif = p.AuditEntraActif; c.AuditEntraTenantId = p.AuditEntraTenantId; c.AuditEntraClientId = p.AuditEntraClientId;
                c.AuditEntraApplicationObjetId = p.AuditEntraApplicationObjetId; c.AuditEntraNom = p.AuditEntraNom;
                c.AuditEntraCertificatPfx = _secrets.Lire(p.AuditEntraCertificatProtege); c.AuditEntraCertificatExpiration = p.AuditEntraCertificatExpiration;
            }
        }

        var clair = JsonSerializer.SerializeToUtf8Bytes(c, Json);
        try
        {
            var sel = RandomNumberGenerator.GetBytes(16);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var tag = new byte[16];
            var chiffre = new byte[clair.Length];
            var cle = Rfc2898DeriveBytes.Pbkdf2(phrase, sel, Iterations, HashAlgorithmName.SHA256, 32);
            using (var aes = new AesGcm(cle, 16))
                aes.Encrypt(nonce, clair, chiffre, tag, Encoding.UTF8.GetBytes(Format));
            CryptographicOperations.ZeroMemory(cle);

            var env = new Enveloppe
            {
                Format = Format, Version = 1, Kdf = "PBKDF2-HMAC-SHA256", Iterations = Iterations,
                Sel = Convert.ToBase64String(sel), Nonce = Convert.ToBase64String(nonce),
                Tag = Convert.ToBase64String(tag), Donnees = Convert.ToBase64String(chiffre),
            };
            return JsonSerializer.SerializeToUtf8Bytes(env, Json);
        }
        finally { CryptographicOperations.ZeroMemory(clair); }
    }

    /// <summary>Remplace toute la configuration par celle du fichier. Renvoie true si la connexion Microsoft a change (redemarrage requis).</summary>
    public bool Importer(byte[] fichier, string phrase)
    {
        Enveloppe env;
        try { env = JsonSerializer.Deserialize<Enveloppe>(fichier) ?? throw new InvalidDataException(); }
        catch (JsonException) { throw new InvalidDataException("Ce fichier n’est pas une sauvegarde de la plateforme."); }
        if (env.Format != Format || env.Version != 1 || env.Iterations < 100_000 || env.Iterations > 10_000_000)
            throw new InvalidDataException("Ce fichier n’est pas une sauvegarde de la plateforme (ou sa version n’est pas prise en charge).");

        byte[] clair;
        try
        {
            var sel = Convert.FromBase64String(env.Sel);
            var nonce = Convert.FromBase64String(env.Nonce);
            var tag = Convert.FromBase64String(env.Tag);
            var chiffre = Convert.FromBase64String(env.Donnees);
            var cle = Rfc2898DeriveBytes.Pbkdf2(phrase, sel, env.Iterations, HashAlgorithmName.SHA256, 32);
            clair = new byte[chiffre.Length];
            using (var aes = new AesGcm(cle, 16))
                aes.Decrypt(nonce, chiffre, tag, clair, Encoding.UTF8.GetBytes(Format));
            CryptographicOperations.ZeroMemory(cle);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
        {
            throw new InvalidDataException("Phrase secrète incorrecte ou fichier altéré.");
        }

        Contenu c;
        try { c = JsonSerializer.Deserialize<Contenu>(clair) ?? throw new InvalidDataException(); }
        finally { CryptographicOperations.ZeroMemory(clair); }

        ControlerContenu(c);

        var p = _db.LireParametres();

        _db.BeginTrans();
        try
        {
            _db.Comptes.DeleteAll();
            _db.Domaines.DeleteAll();
            _db.Serveurs.DeleteAll();

            var correspondance = new Dictionary<string, ObjectId>();
            foreach (var x in c.Comptes)
            {
                var compte = new CompteService
                {
                    Libelle = x.Libelle, Identifiant = x.Identifiant, Description = x.Description,
                    MotDePasseProtege = string.IsNullOrEmpty(x.MotDePasse) ? null : _secrets.Proteger(x.MotDePasse),
                };
                _db.Comptes.Insert(compte);
                correspondance[x.Ref] = compte.Id;
            }
            ObjectId? Ref(string? r) => r is not null && correspondance.TryGetValue(r, out var id) ? id : null;

            foreach (var x in c.Domaines)
                _db.Domaines.Insert(new DomaineAD
                {
                    Nom = x.Nom, ControleurDomaine = x.ControleurDomaine, CompteServiceId = Ref(x.CompteRef),
                    AuditComptes = x.AuditComptes, AuditOrdinateurs = x.AuditOrdinateurs, Actif = x.Actif,
                });
            foreach (var x in c.Serveurs)
                _db.Serveurs.Insert(new ServeurFichiers
                {
                    Nom = x.Nom, Chemins = x.Chemins, DomaineConforme = x.DomaineConforme,
                    DomainesToleres = x.DomainesToleres, CompteServiceId = Ref(x.CompteRef), Actif = x.Actif,
                    PartagesAuto = x.PartagesAuto, Exclusions = (x.Exclusions ?? new()).Take(50).ToList(),
                    HeureScan = Valider.Heure(x.HeureScan) ? x.HeureScan : "",
                });

            _db.EnregistrerMessagerie(new Messagerie
            {
                Active = c.Messagerie.Active, ServeurSmtp = c.Messagerie.ServeurSmtp, Port = c.Messagerie.Port,
                Expediteur = c.Messagerie.Expediteur, Identifiant = c.Messagerie.Identifiant,
                MotDePasseProtege = string.IsNullOrEmpty(c.Messagerie.MotDePasse) ? null : _secrets.Proteger(c.Messagerie.MotDePasse),
                Mode = c.Messagerie.Mode,
                // Sauvegarde ancienne (choix globaux) : la migration de LireMessagerie les reporte sur chaque destinataire.
                JoindreParc = c.Messagerie.JoindreParc, JoindreUtilisateurs = c.Messagerie.JoindreUtilisateurs, JoindreServeursFichiers = c.Messagerie.JoindreServeursFichiers, RevocationTolerante = c.Messagerie.RevocationTolerante,
                PiecesParDestinataire = c.Messagerie.PiecesParDestinataire,
                Abonnes = c.Messagerie.Abonnes.Count > 0
                    ? c.Messagerie.Abonnes.Select(a => new Abonne { Adresse = a.Adresse, Frequence = a.Frequence, JoindreUtilisateurs = a.JoindreUtilisateurs, JoindreOrdinateurs = a.JoindreOrdinateurs, JoindreServeursFichiers = a.JoindreServeursFichiers, JoindreEntra = a.JoindreEntra }).ToList()
                    : c.Messagerie.Destinataires.Select(d => new Abonne { Adresse = d }).ToList(),
            });

            p.NomOrganisation = c.NomOrganisation;
            if (c.JournalJours is { } jj) p.JournalJours = jj;
            if (c.JournalMaxEntrees is { } jm) p.JournalMaxEntrees = jm;
            if (c.MesuresJours is { } mj) p.MesuresJours = mj;
            if (c.Archives is { } ar) p.Archives = ar.Where(x => CategoriesArchive.Toutes.Contains(x.Key)).ToDictionary(x => x.Key, x => x.Value);
            if (c.ExportLogs is not null)
            {
                // Toujours importes DESACTIVES : un serveur de test restaure depuis la production n'ecrit pas dans le Graylog de production.
                foreach (var x in c.ExportLogs)
                    _db.DestinationsLogs.Upsert(new DestinationLogs
                    {
                        Id = x.Id, Active = false, Hote = x.Hote, Port = x.Port, Transport = x.Transport, EnTeteNom = x.EnTeteNom,
                        EnTeteValeurProtegee = string.IsNullOrEmpty(x.EnTeteValeur) ? null : _secrets.Proteger(x.EnTeteValeur), Empreinte = x.Empreinte, Facilite = x.Facilite,
                    });
                foreach (var id in _db.LogsEnAttente.FindAll().Select(x => x.Id).ToList()) _db.LogsEnAttente.Delete(id);
            }
            p.HeureAudit = c.HeureAudit;
            p.LangueDefaut = c.LangueDefaut;
            Traducteur.LangueServeur = c.LangueDefaut;
            p.AdresseSite = c.AdresseSite;
            p.CertAutorite = c.CertAutorite;
            p.CertModele = c.CertModele;
            p.CertNoms = c.CertNoms.ToList();
            p.JoursInactif = c.JoursInactif;
            p.JoursObsolete = c.JoursObsolete; p.OrdinateursJoursCritique = c.OrdinateursJoursCritique;
            p.ComptesJoursInactif = c.ComptesJoursInactif; p.ComptesJoursObsolete = c.ComptesJoursObsolete; p.ComptesJoursCritique = c.ComptesJoursCritique; p.ComptesIgnorerMdpNExpireJamais = c.ComptesIgnorerMdpNExpireJamais; p.ComptesIgnorerAgeMdpServices = c.ComptesIgnorerMdpNExpireJamais && c.ComptesIgnorerAgeMdpServices;
            p.OusAdministrateurs = c.OusAdministrateurs; p.OusServices = c.OusServices; p.OusUtilisateurs = c.OusUtilisateurs;
            p.ReglesOrdinateurs = c.ReglesOrdinateurs; p.OusPostes = c.OusPostes; p.OusServeurs = c.OusServeurs;
            p.AuditEntraComptesUrgence = c.AuditEntraComptesUrgence.Where(x => x.Length <= 320).Take(20).ToList();
            if (c.InclutConnexionMicrosoft && !string.IsNullOrEmpty(c.AuditEntraClientId) && !string.IsNullOrEmpty(c.AuditEntraCertificatPfx))
            {
                p.AuditEntraActif = c.AuditEntraActif; p.AuditEntraTenantId = c.AuditEntraTenantId ?? ""; p.AuditEntraClientId = c.AuditEntraClientId;
                p.AuditEntraApplicationObjetId = c.AuditEntraApplicationObjetId; p.AuditEntraNom = c.AuditEntraNom ?? "";
                p.AuditEntraCertificatProtege = _secrets.Proteger(c.AuditEntraCertificatPfx); p.AuditEntraCertificatExpiration = c.AuditEntraCertificatExpiration;
                p.AuditEntraConnexionsDisponibles = p.AuditEntraMfaDisponible = p.AuditEntraLicencesDisponibles = p.AuditEntraTypesBoiteDisponibles = null;
            }
            if (c.InclutConnexionMicrosoft)
            {
                p.EntraTenantId = c.EntraTenantId!;
                p.EntraClientId = c.EntraClientId!;
                p.EntraClientSecretProtege = string.IsNullOrEmpty(c.EntraClientSecret) ? null : _secrets.Proteger(c.EntraClientSecret);
                p.EntraCertificatProtege = string.IsNullOrEmpty(c.EntraCertificatPfx) ? null : _secrets.Proteger(c.EntraCertificatPfx);
                p.EntraCertificatExpiration = c.EntraCertificatExpiration;
                p.EntraApplicationObjetId = c.EntraApplicationObjetId;
                p.EntraServicePrincipalId = c.EntraServicePrincipalId;
                p.RolesActifs = c.RolesActifs;
                p.RoleAdministrateurId = c.RoleAdministrateurId;
                p.RoleLecteurId = c.RoleLecteurId;
                p.GroupeAutoriseId = c.GroupeAutoriseId;
            }
            _db.EnregistrerParametres(p);
            _db.Commit();
        }
        catch
        {
            _db.Rollback();
            throw;
        }

        // Connexion Microsoft importee : la prise en compte demande un redemarrage.
        return c.InclutConnexionMicrosoft;
    }

    /// <summary>Un fichier importe est une saisie comme une autre : memes regles que les formulaires.</summary>
    private static void ControlerContenu(Contenu c)
    {
        void Exiger(bool ok, string message) { if (!ok) throw new InvalidDataException("Fichier refusé : " + message); }

        Exiger(c.Version == 1, "version de contenu inconnue");
        Exiger(Valider.Heure(c.HeureAudit), "heure d'audit invalide");
        c.LangueDefaut ??= "en";
        Exiger(Traducteur.Langues.Contains(c.LangueDefaut), "langue par défaut invalide");
        Exiger(c.AdresseSite == "" || Valider.Hote(c.AdresseSite.Split(':')[0]), "adresse du site invalide");
        c.CertNoms ??= new();
        Exiger(c.CertAutorite == "" || CertificatHttps.AutoriteValide(c.CertAutorite), "autorité de certification invalide");
        Exiger(c.CertModele == "" || CertificatHttps.ModeleValide(c.CertModele), "modèle de certificat invalide");
        Exiger(c.CertNoms.Count <= 10 && c.CertNoms.All(Valider.Hote), "noms DNS du certificat invalides");
        Exiger((c.RoleAdministrateurId is null || Valider.Guid(c.RoleAdministrateurId)) && (c.RoleLecteurId is null || Valider.Guid(c.RoleLecteurId)), "rôles invalides");
        Exiger(c.JoursInactif >= 0 && c.JoursObsolete >= 0 && c.OrdinateursJoursCritique >= 0 && c.ComptesJoursCritique >= 0
               && (c.ComptesJoursInactif ?? 0) >= 0 && (c.ComptesJoursObsolete ?? 0) >= 0, "seuils invalides");
        c.OusAdministrateurs ??= new(); c.OusServices ??= new(); c.OusUtilisateurs ??= new(); c.OusPostes ??= new(); c.OusServeurs ??= new(); c.ReglesOrdinateurs ??= new();
        foreach (var l in new[] { c.OusAdministrateurs, c.OusServices, c.OusUtilisateurs, c.OusPostes, c.OusServeurs })
        {
            Exiger(l.Count <= 100, "trop d'OU");
            for (var i = 0; i < l.Count; i++) { var n = ClassementComptes.Normaliser(l[i]); Exiger(n is not null, "OU invalide"); l[i] = n!; }
        }
        Exiger(c.ReglesOrdinateurs.Count <= CatalogueSystemes.Tous.Length && c.ReglesOrdinateurs.All(r =>
            CatalogueSystemes.Tous.Any(d => d.Cle == r.Cle) && r.Points is >= 0 and <= 100 && CatalogueSystemes.CriticitesMin.Contains(r.CriticiteMin ?? "")), "règles de criticité invalides");
        foreach (var x in c.Comptes) Exiger(Valider.Libelle(x.Libelle) && Valider.Compte(x.Identifiant), $"compte '{x.Libelle}' invalide");
        foreach (var x in c.Domaines) Exiger(Valider.Fqdn(x.Nom) && Valider.Hote(x.ControleurDomaine), $"domaine '{x.Nom}' invalide");
        foreach (var x in c.Serveurs)
            Exiger(Valider.Libelle(x.Nom) && x.Chemins.All(Valider.Chemin)
                   && (x.DomaineConforme == "" || Valider.Fqdn(x.DomaineConforme)), $"serveur '{x.Nom}' invalide");
        Exiger(c.Messagerie.Destinataires.All(Valider.Courriel) && c.Messagerie.Abonnes.All(a => Valider.Courriel(a.Adresse) && Frequences.Valide(a.Frequence))
               && c.Messagerie.Abonnes.Count <= 50 && ModesEnvoi.Valide(c.Messagerie.Mode), "messagerie invalide");
        Exiger(c.Messagerie.Port is >= 1 and <= 65535, "port SMTP invalide");
        Exiger(c.JournalJours is null or 0 or (>= Pages.Configuration.SauvegardeModel.MinJournalJours and <= 36500)
               && c.JournalMaxEntrees is null or 0 or (>= Pages.Configuration.SauvegardeModel.MinJournalEntrees and <= 10_000_000)
               && c.MesuresJours is null or 0 or (>= Pages.Configuration.SauvegardeModel.MinMesuresJours and <= 36500), "conservation invalide");
        Exiger(c.Archives is null || c.Archives.Values.All(a => a is not null && a.Jours is >= 0 and <= Audit.ArchivesAudit.MaxJours && a.MaxMo is >= 0 and <= Audit.ArchivesAudit.MaxMo), "conservation des archives invalide");
        if (c.ExportLogs is not null)
        {
            Exiger(c.ExportLogs.Count <= 2 && c.ExportLogs.Select(x => x.Id).Distinct().Count() == c.ExportLogs.Count, "export des logs invalide");
            foreach (var x in c.ExportLogs)
            {
                x.Hote ??= ""; x.Transport ??= ""; x.EnTeteNom ??= ""; x.Empreinte ??= "";
                var d = new DestinationLogs { Id = x.Id ?? "", Hote = x.Hote, Port = x.Port, Transport = x.Transport, EnTeteNom = x.EnTeteNom, Empreinte = x.Empreinte, Facilite = x.Facilite };
                Exiger(ReglesExportLogs.Erreur(d) is null && (string.IsNullOrEmpty(x.EnTeteValeur) || ReglesExportLogs.ValeurEnTeteValide(x.EnTeteValeur)), "export des logs invalide");
            }
        }
        if (c.InclutConnexionMicrosoft)
            Exiger(Valider.Guid(c.EntraTenantId) && Valider.Guid(c.EntraClientId)
                   && (!string.IsNullOrEmpty(c.EntraClientSecret) || !string.IsNullOrEmpty(c.EntraCertificatPfx))
                   && (string.IsNullOrEmpty(c.GroupeAutoriseId) || Valider.Guid(c.GroupeAutoriseId)), "connexion Microsoft invalide");
    }
}
