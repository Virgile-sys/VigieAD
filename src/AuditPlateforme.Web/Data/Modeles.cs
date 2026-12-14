using LiteDB;

namespace AuditPlateforme.Web.Data;

/// <summary>Parametres generaux (document unique, Id = 1).</summary>
public class Parametres
{
    public int Id { get; set; } = 1;
    public string NomOrganisation { get; set; } = "";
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
    /// <summary>Nom NetBIOS (court) du domaine, releve lors de la collecte.</summary>
    public string? NomNetBIOS { get; set; }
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
}

// ---------- Resultats des audits

public static class Categories
{
    public const string Utilisateurs = "Utilisateurs";
    public const string Ordinateurs = "Ordinateurs";
    public const string Permissions = "Permissions";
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
    public string Adresse { get; set; } = "";
    public string Frequence { get; set; } = Frequences.Quotidienne;
}

public static class ModesEnvoi
{
    public const string Microsoft365 = "Microsoft365";
    public const string Smtp = "Smtp";
    public static bool Valide(string? m) => m is Microsoft365 or Smtp;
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
