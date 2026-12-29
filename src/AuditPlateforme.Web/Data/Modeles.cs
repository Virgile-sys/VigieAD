using LiteDB;

namespace AuditPlateforme.Web.Data;

/// <summary>Parametres generaux (document unique, Id = 1).</summary>
public class Parametres
{
    /// <summary>Conservation du journal en jours (0 = illimitee). Minimum 30 quand elle est reglee.</summary>
    /// <summary>Conservation de l'historique des anomalies (mesures quotidiennes des courbes) en jours (0 = illimitee, sinon au moins 100).</summary>
    public int MesuresJours { get; set; }
    /// <summary>Archives des audits detailles, par categorie (CategoriesArchive) : jours (0 = pas d'archive) et taille maximale.</summary>
    public Dictionary<string, ReglageArchive> Archives { get; set; } = new();
    public int JournalJours { get; set; }
    /// <summary>Nombre maximal d'entrees du journal (0 = illimite). Minimum 1000 quand il est regle.</summary>
    public int JournalMaxEntrees { get; set; }

    public int Id { get; set; } = 1;
    public string NomOrganisation { get; set; } = "";
    /// <summary>Langue par defaut : utilisateurs sans choix, mails, descriptions Entra ID, logs du serveur.</summary>
    public string LangueDefaut { get; set; } = "en";
    /// <summary>Connexion Microsoft configuree (inscription Entra faite).</summary>
    public bool ConfigurationInitialeTerminee { get; set; }
    /// <summary>Compte Admin de secours : empreinte PBKDF2 du mot de passe (jamais le mot de passe).</summary>
    public string? AdminSecoursEmpreinte { get; set; }
    public DateTime? AdminSecoursModifie { get; set; }

    // Connexion Microsoft (Entra ID)
    public string EntraTenantId { get; set; } = "";
    public string EntraClientId { get; set; } = "";
    /// <summary>Secret client chiffre (Data Protection). Jamais renvoye au navigateur.</summary>
    public string? EntraClientSecretProtege { get; set; }
    /// <summary>Identifiant d'objet du groupe autorise (facultatif mais recommande).</summary>
    public string? GroupeAutoriseId { get; set; }
    /// <summary>Certificat client (PFX, chiffre par Data Protection). Prefere au secret client.</summary>
    public string? EntraCertificatProtege { get; set; }
    public DateTime? EntraCertificatExpiration { get; set; }
    /// <summary>Identifiant d'objet de l'inscription d'application (si creee automatiquement).</summary>
    public string? EntraApplicationObjetId { get; set; }
    /// <summary>Id d'objet de l'application d'entreprise (service principal), utile pour les droits Exchange.</summary>
    public string? EntraServicePrincipalId { get; set; }

    // Audit Microsoft Entra ID : application distincte, lecture seule (User.Read.All, AuditLog.Read.All, RoleManagement.Read.Directory)
    public bool AuditEntraActif { get; set; }
    public string AuditEntraTenantId { get; set; } = "";
    public string AuditEntraClientId { get; set; } = "";
    public string? AuditEntraApplicationObjetId { get; set; }
    /// <summary>Nom affiche de la cible (domaine par defaut du locataire, ex. contoso.onmicrosoft.com).</summary>
    public string AuditEntraNom { get; set; } = "";
    public string? AuditEntraCertificatProtege { get; set; }
    public DateTime? AuditEntraCertificatExpiration { get; set; }
    /// <summary>Comptes d'urgence (UPN) : jamais signales comme dormants (ils ne doivent servir qu'en cas de crise).</summary>
    public List<string> AuditEntraComptesUrgence { get; set; } = new();
    /// <summary>Donnees disponibles au dernier audit (null = jamais audite) : dates de connexion et MFA demandent Entra ID P1/P2.</summary>
    public bool? AuditEntraConnexionsDisponibles { get; set; }
    public bool? AuditEntraMfaDisponible { get; set; }
    /// <summary>Noms des licences (droit LicenseAssignment.Read.All) ; false = droit absent, identifiants seulement.</summary>
    public bool? AuditEntraLicencesDisponibles { get; set; }
    /// <summary>Type de boite aux lettres (droit MailboxSettings.Read) ; false = droit absent.</summary>
    public bool? AuditEntraTypesBoiteDisponibles { get; set; }

    // Planification et seuils des audits
    public string HeureAudit { get; set; } = "02:00";
    public int JoursInactif { get; set; } = 90;
    public int JoursObsolete { get; set; } = 180;
    /// <summary>Ordinateur actif sans connexion depuis ce nombre de jours (ou jamais connecte et cree depuis) : criticite CRITIQUE. 0 = desactive.</summary>
    public int OrdinateursJoursCritique { get; set; } = 365;

    // Criticite des comptes utilisateurs (page Configuration > Comptes utilisateurs)
    /// <summary>Seuil « obsolete » propre aux comptes utilisateurs ; null = seuil general (JoursObsolete).</summary>
    public int? ComptesJoursObsolete { get; set; }
    /// <summary>Seuil « inactif » propre aux comptes utilisateurs ; null = ancien seuil commun (JoursInactif, qui reste celui des ordinateurs).</summary>
    public int? ComptesJoursInactif { get; set; }
    /// <summary>Compte actif sans connexion depuis ce nombre de jours (ou jamais connecte et cree depuis) : criticite CRITIQUE. 0 = desactive.</summary>
    public int ComptesJoursCritique { get; set; } = 365;
    /// <summary>Ne pas penaliser « mot de passe n'expire jamais » (choix de l'organisation, conforme aux recommandations NIST/ANSSI sans expiration periodique).</summary>
    public bool ComptesIgnorerMdpNExpireJamais { get; set; }
    /// <summary>Comptes de service non privilegies : ne pas penaliser l'anciennete du mot de passe. N'agit que si ComptesIgnorerMdpNExpireJamais est actif.</summary>
    public bool ComptesIgnorerAgeMdpServices { get; set; }
    /// <summary>OU (noms distinctifs) des comptes d'administration, de service et des utilisateurs ; sous-OU incluses, la plus precise l'emporte.</summary>
    public List<string> OusAdministrateurs { get; set; } = new();
    public List<string> OusServices { get; set; } = new();
    public List<string> OusUtilisateurs { get; set; } = new();

    // Criticite des ordinateurs (page Criticites > Criticite ordinateurs) ; regles absentes = valeurs par defaut du catalogue.
    public List<RegleSysteme> ReglesOrdinateurs { get; set; } = new();
    /// <summary>Points des regles Entra ID modifies (absents = valeur par defaut, voir CollecteEntra.ReglesPoints).</summary>
    public Dictionary<string, int> PointsEntra { get; set; } = new();
    public int EntraSeuilCritique { get; set; } = 60;
    public int EntraSeuilEleve { get; set; } = 35;
    public int EntraSeuilMoyen { get; set; } = 15;
    /// <summary>Criticite par motif NTFS (absents = valeur par defaut, voir EnregistrementNtfs.MotifsReglables) ; "" = ignore.</summary>
    public Dictionary<string, string> CriticitesNtfs { get; set; } = new();
    /// <summary>OU des postes de travail et des serveurs : definissent le type affiche (hors de ces OU : d'apres le systeme).</summary>
    public List<string> OusPostes { get; set; } = new();
    public List<string> OusServeurs { get; set; } = new();
    /// <summary>Adresse du site (pour les liens dans les mails), ex. audit.contoso.local.</summary>
    public string AdresseSite { get; set; } = "";
    /// <summary>Adresse deja declaree comme adresse de redirection dans l'application Entra.</summary>
    public string AdresseDeclareeEntra { get; set; } = "";
    /// <summary>Date (locale) du dernier audit planifie lance.</summary>
    public DateTime? DernierAuditPlanifie { get; set; }

    // Roles (Lecteur / Administrateur) definis dans l'application Entra
    /// <summary>Vrai des que les roles existent dans Entra : l'acces exige alors un role.</summary>
    public bool RolesActifs { get; set; }
    public string? RoleLecteurId { get; set; }
    public string? RoleAdministrateurId { get; set; }
    /// <summary>Derniere liste connue des affectations (affichage sans connexion Microsoft).</summary>
    public List<AffectationRole> Affectations { get; set; } = new();
    public DateTime? AffectationsLuesLe { get; set; }

    // Certificat HTTPS demande a la PKI du domaine (AD CS) par une tache SYSTEM, jamais par le site.
    /// <summary>Configuration de l'autorite, format certutil : serveur\Nom de l'autorite.</summary>
    public string CertAutorite { get; set; } = "";
    /// <summary>Nom (court) du modele de certificat, ex. WebServerAudit.</summary>
    public string CertModele { get; set; } = "";
    /// <summary>Noms DNS du certificat ; le premier sert de sujet.</summary>
    public List<string> CertNoms { get; set; } = new();
}

public class AffectationRole
{
    public string Id { get; set; } = "";
    public string PrincipalId { get; set; } = "";
    public string Nom { get; set; } = "";
    public string Type { get; set; } = "";
    public string Role { get; set; } = "";
}

/// <summary>Compte utilise pour interroger un domaine ou un serveur de fichiers.</summary>
public class CompteService
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public string Libelle { get; set; } = "";
    /// <summary>DOMAINE\utilisateur ou utilisateur@domaine.</summary>
    public string Identifiant { get; set; } = "";
    public string? MotDePasseProtege { get; set; }
    public string Description { get; set; } = "";
    public DateTime ModifieLe { get; set; } = DateTime.UtcNow;
}

public class DomaineAD
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    /// <summary>Nom DNS du domaine, ex. contoso.local.</summary>
    public string Nom { get; set; } = "";
    /// <summary>Controleur de domaine a interroger (FQDN).</summary>
    public string ControleurDomaine { get; set; } = "";
    /// <summary>Compte a utiliser ; null = compte du service d'audit lui-meme.</summary>
    public ObjectId? CompteServiceId { get; set; }
    public bool AuditComptes { get; set; } = true;
    public bool AuditOrdinateurs { get; set; } = true;
    public bool Actif { get; set; } = true;
    /// <summary>Resultat du dernier test d'acces.</summary>
    public DateTime? DernierTestLe { get; set; }
    public bool DernierTestReussi { get; set; }
    public string DernierTestMessage { get; set; } = "";
    /// <summary>Dernier test : Negotiate a reussi mais Kerberos a echoue (connexion en NTLM seulement).</summary>
    public bool DernierTestNtlm { get; set; }
    public string DernierTestNtlmDetail { get; set; } = "";
    /// <summary>Nom NetBIOS (court) du domaine, releve lors de la collecte.</summary>
    public string? NomNetBIOS { get; set; }
    /// <summary>SID du domaine (S-1-5-21-x-y-z), releve lors de la collecte : sert a nommer les SID que les serveurs de fichiers ne resolvent pas.</summary>
    public string? Sid { get; set; }
}

public class ServeurFichiers
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    /// <summary>Nom affiche et utilise pour les courbes.</summary>
    public string Nom { get; set; } = "";
    /// <summary>Chemins racine a auditer (UNC ou locaux).</summary>
    public List<string> Chemins { get; set; } = new();
    /// <summary>Domaine considere comme conforme pour les ACL.</summary>
    public string DomaineConforme { get; set; } = "";
    public List<string> DomainesToleres { get; set; } = new();
    public ObjectId? CompteServiceId { get; set; }
    public bool Actif { get; set; } = true;
    public DateTime? DernierTestLe { get; set; }
    public bool DernierTestReussi { get; set; }
    public string DernierTestMessage { get; set; } = "";

    // Agent local (scan NTFS execute sur le serveur, resultats envoyes signes en HTTPS)
    /// <summary>Empreinte SHA-256 du code d'inscription a usage unique (jamais le code).</summary>
    public string? InscriptionCodeHache { get; set; }
    public DateTime? InscriptionExpire { get; set; }
    public int InscriptionEchecs { get; set; }
    /// <summary>Cle HMAC propre au serveur, chiffree par Data Protection. Null = pas d'agent.</summary>
    public string? AgentCleProtegee { get; set; }
    public DateTime? AgentInscritLe { get; set; }
    public string? AgentMachine { get; set; }
    public DateTime? AgentDerniereRemontee { get; set; }
    public long AgentDernierHorodatage { get; set; }
    public bool AgentActif => AgentCleProtegee is not null;

    // v1.1 : configuration envoyee a l'agent a chaque sondage (jamais de code ni de commande).
    /// <summary>Analyse les partages du serveur (relus a chaque scan) au lieu de la liste de chemins.</summary>
    public bool PartagesAuto { get; set; }
    /// <summary>Partages (noms) ou chemins exclus du scan.</summary>
    public List<string> Exclusions { get; set; } = new();
    /// <summary>Heure locale du scan quotidien (HH:mm), decidee par la plateforme.</summary>
    public string HeureScan { get; set; } = "";
    /// <summary>Version de l'agent declaree au sondage (null = agent v1, sans sondage).</summary>
    public string? AgentVersion { get; set; }
    /// <summary>Dernier sondage authentifie de l'agent.</summary>
    public DateTime? AgentDernierContact { get; set; }
    /// <summary>Nonces recents des requetes signees (« horodatage:nonce »), contre le rejeu.</summary>
    public List<string> AgentNonces { get; set; } = new();
    /// <summary>Etat du scan : "", Demande, EnCours, Termine, Echec.</summary>
    public string ScanEtat { get; set; } = "";
    public DateTime? ScanDemandeLe { get; set; }
    public string ScanDemandePar { get; set; } = "";
    public DateTime? ScanDebutLe { get; set; }
    public DateTime? ScanFinLe { get; set; }
    public string ScanMessage { get; set; } = "";
    /// <summary>Dernier creneau quotidien deja lance (heure locale).</summary>
    public DateTime? ScanQuotidienLe { get; set; }
}

public static class EtatsScan
{
    public const string Demande = "Demande";
    public const string EnCours = "EnCours";
    public const string Termine = "Termine";
    public const string Echec = "Echec";
}

/// <summary>Dossier d'un serveur de fichiers avec des permissions explicites (dernier scan uniquement).</summary>
public class DossierNtfs
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public string Serveur { get; set; } = "";
    public string Partage { get; set; } = "";
    /// <summary>Chemin affiche (UNC quand le partage est connu).</summary>
    public string Chemin { get; set; } = "";
    /// <summary>Heritage desactive sur ce dossier.</summary>
    public bool HeritageCoupe { get; set; }
    public List<AceNtfs> Aces { get; set; } = new();
    public int Anomalies { get; set; }
    public string CriticiteMax { get; set; } = "";
    public int Score { get; set; }
    /// <summary>Anomalies absentes du scan precedent (0 au premier scan du serveur).</summary>
    public int Nouvelles { get; set; }
}

public class AceNtfs
{
    public string Compte { get; set; } = "";
    public string Droits { get; set; } = "";
    public string Type { get; set; } = "Allow";
    /// <summary>Motifs d'anomalie (textes francais construits par la plateforme).</summary>
    public List<string> Motifs { get; set; } = new();
    /// <summary>Libelle court en langage clair (anomalie la plus grave).</summary>
    public string Libelle { get; set; } = "";
    public string Criticite { get; set; } = "";
    /// <summary>Anomalie absente du scan precedent.</summary>
    public bool Nouveau { get; set; }
}

/// <summary>
/// Compte cite dans les droits NTFS, relu dans un domaine audite : nom retrouve pour un SID que le serveur de fichiers
/// n'a pas su resoudre, et membres des groupes (bornes). Remplace a chaque audit du domaine. Reserve aux administrateurs.
/// </summary>
public class CompteNtfs
{
    /// <summary>Compte tel que releve dans les droits (nom ou SID), en minuscules.</summary>
    public string Id { get; set; } = "";
    public string Domaine { get; set; } = "";
    public string Nom { get; set; } = "";
    public string Sid { get; set; } = "";
    /// <summary>Groupe, Utilisateur, Ordinateur ou Supprime (SID du domaine porte par aucun compte).</summary>
    public string Type { get; set; } = "";
    public bool Actif { get; set; } = true;
    /// <summary>Groupe qui contient tous les comptes du domaine (Utilisateurs du domaine...) : membres non listes.</summary>
    public bool TousLesComptes { get; set; }
    /// <summary>Nombre de comptes membres (directs et imbriques) ; au plus la borne si Tronque.</summary>
    public int Total { get; set; }
    public bool Tronque { get; set; }
    public List<MembreNtfs> Membres { get; set; } = new();
    public List<string> SousGroupes { get; set; } = new();
    public DateTime Le { get; set; }
}

public class MembreNtfs
{
    public string Identifiant { get; set; } = "";
    public string? NomAffiche { get; set; }
    public bool Actif { get; set; } = true;
}

/// <summary>Resume du dernier scan d'un serveur de fichiers (Id = nom du serveur).</summary>
public class ScanNtfs
{
    public string Id { get; set; } = "";
    public DateTime Le { get; set; }
    public string Declenchement { get; set; } = "";
    public int Dossiers { get; set; }
    public int Erreurs { get; set; }
    public int DossiersDetailles { get; set; }
    public bool Tronque { get; set; }
    /// <summary>Anomalies absentes du scan precedent.</summary>
    public int Nouvelles { get; set; }
    public List<PartageNtfs> Partages { get; set; } = new();
}

public class PartageNtfs
{
    public string Nom { get; set; } = "";
    public string Chemin { get; set; } = "";
    public int Dossiers { get; set; }
    public int DossiersExplicites { get; set; }
    public int Anomalies { get; set; }
    public int Critique { get; set; }
    public int Eleve { get; set; }
    public int Moyen { get; set; }
}

// ---------- Resultats des audits

public static class Categories
{
    public const string Utilisateurs = "Utilisateurs";
    public const string Ordinateurs = "Ordinateurs";
    public const string Permissions = "Permissions";
    public const string EntraID = "Entra ID";
}

/// <summary>Compte Microsoft Entra ID du dernier audit (remplace a chaque audit).</summary>
public class CompteEntra
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public string Cible { get; set; } = "";
    public string ObjetId { get; set; } = "";
    public string Upn { get; set; } = "";
    public string? NomAffiche { get; set; }
    /// <summary>Membre ou Invite.</summary>
    public bool Invite { get; set; }
    public bool Actif { get; set; }
    /// <summary>Synchronise depuis l'AD local.</summary>
    public bool Synchronise { get; set; }
    public string? DomaineAD { get; set; }
    public string? IdentifiantAD { get; set; }
    public List<string> Roles { get; set; } = new();
    public bool Privilegie { get; set; }
    /// <summary>null = information indisponible (licence).</summary>
    public bool? MfaEnregistre { get; set; }
    public List<string> MethodesMfa { get; set; } = new();
    public DateTime? DerniereConnexion { get; set; }
    public DateTime? Cree { get; set; }
    public bool Licencie { get; set; }
    /// <summary>Licences attribuees (nom lisible, ou reference Microsoft si le nom est inconnu).</summary>
    public List<string> Licences { get; set; } = new();
    /// <summary>Type de boite : user, shared, room, equipment, linked, others ; null = pas de boite ou information indisponible.</summary>
    public string? TypeBoite { get; set; }
    public string? EtatInvitation { get; set; }
    public DateTime? MdpChange { get; set; }
    public bool MdpNExpireJamais { get; set; }
    public bool Urgence { get; set; }
    public string Usage { get; set; } = "";
    public string Criticite { get; set; } = "";
    public int Score { get; set; }
    public string Raisons { get; set; } = "";
    public DateTime CollecteLe { get; set; } = DateTime.UtcNow;
}

/// <summary>Inventaire complet des ordinateurs d'un domaine, remplace a chaque audit.</summary>
public class Poste
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public string Cible { get; set; } = "";
    public string Nom { get; set; } = "";
    public string? NomDns { get; set; }
    public string? Systeme { get; set; }
    public string? VersionSysteme { get; set; }
    public bool Serveur { get; set; }
    public bool SystemeObsolete { get; set; }
    public bool Actif { get; set; }
    /// <summary>Actif, Inactif ou Obsolete (seuils des Parametres).</summary>
    public string Usage { get; set; } = "";
    public DateTime? DerniereConnexion { get; set; }
    public DateTime? Cree { get; set; }
    public bool BitLocker { get; set; }
    public string Emplacement { get; set; } = "";
    public string? Description { get; set; }
    public string Criticite { get; set; } = "";
    public int Score { get; set; }
    public string Raisons { get; set; } = "";
    public DateTime CollecteLe { get; set; }
}

/// <summary>Regle de criticite d'une famille de systemes (ou de l'absence de BitLocker).</summary>
public class RegleSysteme
{
    public string Cle { get; set; } = "";
    /// <summary>Points ajoutes au score (0 a 100).</summary>
    public int Points { get; set; }
    /// <summary>Criticite minimale d'un ordinateur active concerne ; vide = aucune.</summary>
    public string CriticiteMin { get; set; } = "";
    /// <summary>Compte comme systeme obsolete (compteurs, filtres).</summary>
    public bool Obsolete { get; set; }
}

/// <summary>Compte utilisateur releve lors du dernier audit d'un domaine (avec ou sans anomalie).</summary>
public class CompteUtilisateur
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    /// <summary>Type deduit de l'OU (Administrateur, Service, Utilisateur ; vide = non classe). Calcule a l'affichage, jamais stocke.</summary>
    [LiteDB.BsonIgnore] public string Type { get; set; } = "";
    public string Cible { get; set; } = "";
    /// <summary>sAMAccountName.</summary>
    public string Identifiant { get; set; } = "";
    public string? NomAffiche { get; set; }
    public string? Upn { get; set; }
    public bool Actif { get; set; }
    /// <summary>Actif, Inactif, Obsolete, Jamais utilise ou Desactive.</summary>
    public string Usage { get; set; } = "";
    /// <summary>adminCount = 1 : membre (ou ancien membre) d'un groupe a privileges.</summary>
    public bool Privilegie { get; set; }
    public bool MdpNExpireJamais { get; set; }
    public bool Spn { get; set; }
    public DateTime? DerniereConnexion { get; set; }
    public DateTime? MdpChange { get; set; }
    public DateTime? Cree { get; set; }
    public string Emplacement { get; set; } = "";
    public string? Description { get; set; }
    public string Criticite { get; set; } = "";
    public int Score { get; set; }
    public string Raisons { get; set; } = "";
    public DateTime CollecteLe { get; set; }
}

public static class Criticites
{
    public const string Critique = "CRITIQUE";
    public const string Eleve = "ELEVE";
    public const string Moyen = "MOYEN";
    public const string Faible = "FAIBLE";
    public const string ANettoyer = "A_NETTOYER";
    public const string Info = "INFO";
    /// <summary>Criticites comptees comme anomalies dans les courbes.</summary>
    public static bool EstAnomalie(string c) => c is Critique or Eleve or Moyen or ANettoyer;
}

/// <summary>Une execution de l'audit (planifiee ou manuelle).</summary>
public class Execution
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public DateTime Debut { get; set; } = DateTime.UtcNow;
    public DateTime? Fin { get; set; }
    public string Declenchement { get; set; } = "";
    public string Statut { get; set; } = "EnCours";
    /// <summary>Libelle affiche du statut (le code « EnCours » est conserve en base).</summary>
    public static string Libelle(string statut) => statut == "EnCours" ? "En cours" : statut;
    public List<string> Messages { get; set; } = new();
}

/// <summary>Comptage d'un jour pour une cible (domaine ou serveur) et une categorie. Cle unique : Jour|Cible|Categorie.</summary>
public class Mesure
{
    public string Id { get; set; } = "";
    public DateTime Jour { get; set; }
    public string Cible { get; set; } = "";
    public string Categorie { get; set; } = "";
    public int Total { get; set; }
    public int Anomalies { get; set; }
    public int Critique { get; set; }
    public int Eleve { get; set; }
    public int Moyen { get; set; }
    public int ANettoyer { get; set; }
    public DateTime MesureLe { get; set; } = DateTime.UtcNow;
    public static string Cle(DateTime jour, string cible, string categorie) => $"{jour:yyyy-MM-dd}|{cible.ToLowerInvariant()}|{categorie}";
}

/// <summary>Detail des anomalies du dernier audit d'une cible (remplace a chaque audit).</summary>
public class Anomalie
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public string Cible { get; set; } = "";
    public string Categorie { get; set; } = "";
    public string Objet { get; set; } = "";
    public string Criticite { get; set; } = "";
    public int Score { get; set; }
    public string Raisons { get; set; } = "";
}

public class Messagerie
{
    public int Id { get; set; } = 1;
    public bool Active { get; set; }
    /// <summary>"Microsoft365" (Graph + certificat de l'application, aucun mot de passe) ou "Smtp".</summary>
    public string Mode { get; set; } = ModesEnvoi.Microsoft365;
    /// <summary>Date du dernier droit d'envoi donne (bouton automatique ou commandes PowerShell declarees executees), pour le delai de 2 h.</summary>
    public DateTime? ConfigureeLe { get; set; }
    /// <summary>Boite pour laquelle le droit d'envoi a ete donne (null : jamais). Differente de Expediteur = autorisation a refaire.</summary>
    public string? BoiteAutorisee { get; set; }
    /// <summary>"automatique" (verifie par VigieAD) ou "powershell" (declare par l'administrateur).</summary>
    public string? AutorisationMethode { get; set; }
    public bool DroitDonne => !string.IsNullOrEmpty(BoiteAutorisee) && string.Equals(BoiteAutorisee, Expediteur, StringComparison.OrdinalIgnoreCase);
    public string ServeurSmtp { get; set; } = "smtp.office365.com";
    public int Port { get; set; } = 587;
    public string Expediteur { get; set; } = "";
    public string Identifiant { get; set; } = "";
    public string? MotDePasseProtege { get; set; }
    /// <summary>Ancien format (v0.1), converti en Abonnes a la lecture.</summary>
    public List<string> Destinataires { get; set; } = new();
    public List<Abonne> Abonnes { get; set; } = new();
    /// <summary>Joindre au rapport la page HTML du parc informatique (CSV inclus).</summary>
    public bool JoindreParc { get; set; }
    /// <summary>Joindre au rapport la page HTML des comptes utilisateurs (CSV inclus).</summary>
    public bool JoindreUtilisateurs { get; set; }
    /// <summary>Joindre au rapport le rapport HTML des serveurs de fichiers (carte des permissions : sensible).</summary>
    public bool JoindreServeursFichiers { get; set; }
    /// <summary>Vrai une fois les anciens choix globaux (JoindreParc, JoindreUtilisateurs, JoindreServeursFichiers) reportes sur chaque destinataire.</summary>
    public bool PiecesParDestinataire { get; set; }
    /// <summary>
    /// SMTP : accepter un certificat dont la revocation n'a pas pu etre verifiee (serveur CRL/OCSP injoignable).
    /// La chaine, la date et le nom restent verifies ; un certificat revoque reste refuse.
    /// </summary>
    public bool RevocationTolerante { get; set; }

    /// <summary>Dernier mail de test parti sans erreur (date, adresse, voie).</summary>
    public DateTime? DernierTestLe { get; set; }
    public string? DernierTestAdresse { get; set; }
    public string? DernierTestVia { get; set; }
    /// <summary>Dernier envoi des rapports : date et resultat en clair (aide au diagnostic).</summary>
    public DateTime? DernierRapportLe { get; set; }
    public string? DernierRapportResultat { get; set; }
    public bool DernierRapportReussi { get; set; }
}

public class Abonne
{
    /// <summary>Identifiant de la ligne : une meme adresse peut figurer plusieurs fois (frequences ou pieces jointes differentes).</summary>
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Adresse { get; set; } = "";
    public string Frequence { get; set; } = Frequences.Quotidienne;
    /// <summary>Pieces jointes choisies pour ce destinataire (desactivees par defaut : contenu sensible).</summary>
    public bool JoindreUtilisateurs { get; set; }
    public bool JoindreOrdinateurs { get; set; }
    public bool JoindreServeursFichiers { get; set; }
    public bool JoindreEntra { get; set; }
}

public static class ModesEnvoi
{
    public const string Microsoft365 = "Microsoft365";
    public const string Smtp = "Smtp";
    public static bool Valide(string? m) => m is Microsoft365 or Smtp;

    /// <summary>
    /// Serveur SMTP de Microsoft 365 avec authentification par mot de passe (smtp.office365.com, smtp-mail.outlook.com...) :
    /// Microsoft desactive cette authentification par defaut a partir de fin decembre 2026. Le relais sans mot de passe
    /// (*.mail.protection.outlook.com, connecteur par IP) n'est pas concerne.
    /// </summary>
    public static bool SmtpMicrosoft(string? hote)
    {
        var h = (hote ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (h.EndsWith(".mail.protection.outlook.com", StringComparison.Ordinal)) return false;
        return h == "office365.com" || h.EndsWith(".office365.com", StringComparison.Ordinal) || h == "outlook.com" || h.EndsWith(".outlook.com", StringComparison.Ordinal);
    }

    public const string MessageSmtpMicrosoft = "Microsoft 365 n'accepte plus l'envoi SMTP par mot de passe (authentification de base désactivée par défaut depuis fin décembre 2026) : utilisez le mode Microsoft 365 (Graph), sans mot de passe.";
}

public static class Frequences
{
    public const string Quotidienne = "Quotidienne";
    public const string Hebdomadaire = "Hebdomadaire";
    public const string Mensuelle = "Mensuelle";
    public const string SiHausse = "SiHausse";
    public static readonly (string Code, string Libelle)[] Toutes =
    {
        (Quotidienne, "Chaque jour, après l'audit"),
        (Hebdomadaire, "Chaque lundi (synthèse de la semaine)"),
        (Mensuelle, "Le 1er du mois (synthèse du mois)"),
        (SiHausse, "Seulement si les anomalies augmentent"),
    };
    public static bool Valide(string? f) => Toutes.Any(x => x.Code == f);
    public static string Libelle(string f) => Toutes.FirstOrDefault(x => x.Code == f).Libelle ?? f;
}

/// <summary>Journal des actions effectuees dans la plateforme (tracabilite).</summary>
public class EvenementJournal
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public DateTime Date { get; set; } = DateTime.UtcNow;
    public string Utilisateur { get; set; } = "";
    public string AdresseIp { get; set; } = "";
    public string Action { get; set; } = "";
    public string Detail { get; set; } = "";
}

// ---------------------------------------------------------------- Export des logs (GELF / Syslog)

/// <summary>Destination d'export du journal. Une par format : Id = "gelf" ou "syslog" ; les deux peuvent etre actives ensemble.</summary>
public class DestinationLogs
{
    public const string Gelf = "gelf", Syslog = "syslog";
    public const string Https = "https", TcpTls = "tcp-tls", Tcp = "tcp", Udp = "udp";

    public string Id { get; set; } = Gelf;
    public bool Active { get; set; }
    public string Hote { get; set; } = "";
    public int Port { get; set; }
    public string Transport { get; set; } = Https;
    /// <summary>En-tete d'authentification (GELF HTTPS uniquement), facultatif.</summary>
    public string EnTeteNom { get; set; } = "";
    /// <summary>Valeur chiffree (ProtecteurSecrets). Jamais renvoyee au navigateur.</summary>
    public string? EnTeteValeurProtegee { get; set; }
    /// <summary>Empreinte SHA-256 du certificat du serveur (facultatif) : remplace la verification de chaine, pour un certificat auto-signe.</summary>
    public string Empreinte { get; set; } = "";
    /// <summary>Syslog : 13 = log audit (defaut), 10 = authpriv, 16 a 23 = local0 a local7.</summary>
    public int Facilite { get; set; } = 13;

    public bool Chiffre => Transport is Https or TcpTls;
    public static string[] Transports(string id) => id == Gelf ? new[] { Https, TcpTls, Tcp } : new[] { TcpTls, Tcp, Udp };
    public static int PortDefaut(string id, string transport) => id == Gelf ? 12201 : transport == TcpTls ? 6514 : 514;
}

/// <summary>Etat de fonctionnement, separe des reglages : ecrit par le service d'envoi, jamais par la page.</summary>
public class EtatExportLogs
{
    public string Id { get; set; } = "";
    public DateTime? DernierSucces { get; set; }
    public DateTime? EnEchecDepuis { get; set; }
    public string DerniereErreur { get; set; } = "";
    public long Envoyes { get; set; }
    public long Abandonnes { get; set; }
    public DateTime? DernierAbandon { get; set; }
}

/// <summary>Entree du journal en attente d'envoi. Supprimee quand toutes les destinations de Reste l'ont recue.</summary>
public class LogEnAttente
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public EvenementJournal Evenement { get; set; } = new();
    public List<string> Reste { get; set; } = new();
}

// ---------------------------------------------------------------- Archives des audits detailles

public static class CategoriesArchive
{
    public const string Utilisateurs = "utilisateurs", Parc = "parc", Entra = "entra", Fichiers = "fichiers";
    public static readonly string[] Toutes = { Utilisateurs, Parc, Entra, Fichiers };
    public static string Libelle(string c) => c switch
    {
        Utilisateurs => "Utilisateurs", Parc => "Parc informatique", Entra => "Entra ID", _ => "Serveurs de fichiers",
    };
}

/// <summary>Conservation des archives d'une categorie. Jours = 0 : archivage desactive. MaxMo = 0 : sans limite de taille.</summary>
public class ReglageArchive
{
    public int Jours { get; set; }
    public int MaxMo { get; set; }
}

/// <summary>Etat detaille d'une cible a la date d'un audit (contenu compresse dans le stockage de fichiers de la base).</summary>
public class ArchiveAudit
{
    public ObjectId Id { get; set; } = ObjectId.NewObjectId();
    public string Categorie { get; set; } = "";
    public string Cible { get; set; } = "";
    public DateTime Le { get; set; } = DateTime.UtcNow;
    public int Nombre { get; set; }
    public long Octets { get; set; }
    public string Fichier { get; set; } = "";
}
