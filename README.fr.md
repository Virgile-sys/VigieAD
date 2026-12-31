<div align="center">

<img src="src/AuditPlateforme.Web/wwwroot/images/vigiead-96.png" alt="VigieAD" width="96" height="96">

# VigieAD

**Active Directory, Entra ID et vos serveurs de fichiers sous surveillance, chaque jour.**

[![Dernière version](https://img.shields.io/github/v/release/Virgile-sys/VigieAD?label=version)](../../releases/latest)
![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)
![Windows Server + IIS](https://img.shields.io/badge/Windows%20Server-IIS-0078D4)
![Base embarquée](https://img.shields.io/badge/base-embarqu%C3%A9e-2EA44F)
[![Licence : PolyForm Internal Use 1.0.0](https://img.shields.io/badge/licence-PolyForm%20Internal%20Use%201.0.0-orange)](LICENSE)

[English](README.md) · **Français**

[**Essayer la démo interactive**](https://virgile-sys.github.io/VigieAD/demo/?lang=fr) · [Télécharger](../../releases/latest) · [Captures](#captures-décran)

![Tableau de bord de VigieAD](docs/captures/01b-tableau-de-bord-haut.png)

</div>

VigieAD audite **chaque nuit** vos **domaines Active Directory**, votre **locataire Microsoft Entra ID** et les **permissions NTFS de vos serveurs de fichiers**. Il note chaque anomalie, l'explique en clair et vous montre **l'évolution de votre niveau de sécurité dans le temps**, domaine par domaine et serveur par serveur.

Fini les scripts d'audit lancés une fois et jamais relancés : vous ouvrez une page web et vous voyez si la situation s'améliore ou se dégrade.

Il s'adresse aux administrateurs systèmes des petites et moyennes structures qui veulent une vision claire et honnête de leur annuaire, sans déployer un produit lourd.

## Pourquoi VigieAD ?

- **Prêt en quelques minutes.** Un seul installeur, lancé une fois en administrateur. Pas de SQL Server, pas d'agent payant, aucun service cloud de notre part. Il fonctionne sur un serveur sans accès à Internet.
- **Des tendances, pas des photos.** Chaque audit est conservé sous forme de comptage quotidien des anomalies : vous pouvez montrer les progrès accomplis.
- **Des constats exploitables.** Chaque anomalie a une criticité, un score, une explication en clair et, pour les permissions de fichiers, une correction proposée.
- **En lecture seule.** VigieAD ne modifie jamais rien dans Active Directory, Entra ID ou vos serveurs de fichiers.
- **Tout se configure dans le navigateur.** Domaines, locataire, serveurs de fichiers, messagerie, certificats, conservation : tout se règle dans l'interface web, et l'ensemble de la configuration s'exporte en un fichier chiffré.
- **Sécurisé dès la conception.** Authentification unique Microsoft Entra ID, secrets chiffrés, installation IIS durcie, messages de l'agent signés (détails plus bas).

## Pourquoi ce projet ?

Contrôler un annuaire oblige souvent à passer d'une console à l'autre : Active Directory, Entra ID, serveurs de fichiers. Et un audit ponctuel ne dit rien de ce qui change le lendemain. Or il suffit d'une erreur d'un prestataire ou d'un membre de l'équipe (un droit trop large, un compte à privilèges oublié) pour ouvrir une faille.

VigieAD est né de ce besoin : rassembler ces informations au même endroit, les contrôler chaque nuit et prévenir par mail quand le nombre d'anomalies augmente.

**Et PingCastle ou Purple Knight ?** Ce sont d'excellents outils d'évaluation, plus poussés sur certains risques propres à Active Directory, comme les relations d'approbation. Leurs éditions gratuites se lancent à la demande et donnent une photo à un instant donné ; le suivi continu relève d'offres payantes de leurs éditeurs. VigieAD est complémentaire : gratuit pour l'usage interne de votre organisation et léger (un site IIS et une base embarquée, sans SQL Server), il suit l'évolution au jour le jour et couvre aussi les permissions NTFS des serveurs de fichiers.

## Ce qui est contrôlé

**Comptes utilisateurs Active Directory**
- Comptes dormants, jamais utilisés depuis leur création, expirés mais toujours actifs
- Mots de passe qui n'expirent jamais, non requis ou non renouvelés depuis trop longtemps
- Comptes à privilèges (AdminCount) dormants, hors des OU d'administration, ou désactivés mais encore membres de groupes à privilèges
- Faiblesses Kerberos : comptes « kerberoastables » (SPN sur un utilisateur), AS-REP Roasting, délégation non contrainte, comptes limités à RC4/DES
- Utilisation du compte Administrateur intégré (RID 500)

**Ordinateurs**
- Absence de clé de récupération BitLocker dans l'AD
- Systèmes d'exploitation obsolètes ou en fin de support, par famille
- Postes et serveurs inactifs, avec des seuils réglables

**Microsoft Entra ID (lecture seule, Microsoft Graph)**
- Administrateurs sans MFA ou protégés seulement par SMS, appel ou courriel
- Administrateurs synchronisés depuis l'AD local, administrateurs invités, trop d'administrateurs généraux ou un seul
- Comptes et administrateurs dormants, comptes désactivés dans l'AD mais toujours actifs dans Entra ID
- Licences attribuées à des comptes désactivés ou bloqués, boîtes partagées, salles et équipements autorisés à se connecter
- Comptes d'urgence déclarables, pour qu'ils ne soient jamais signalés comme dormants

**Serveurs de fichiers (NTFS)**
- Contrôle total ouvert à presque tout le monde, ou contrôle total / gestion des autorisations donnés à des groupes très larges
- Droits explicites accordés à des utilisateurs plutôt qu'à des groupes, ou à des comptes ordinateurs
- Droits accordés à des comptes d'un autre domaine, non approuvé
- SID orphelins (comptes supprimés encore présents dans les ACL), avec traduction des SID bien connus
- Partages détectés automatiquement, analyses à la demande, nouveautés signalées, commandes `icacls` proposées

Chaque règle, score et seuil se règle depuis les pages **Criticités**.

## Captures d'écran

*Toutes les captures utilisent des données entièrement fictives (Contoso, Fabrikam).*

| | |
|---|---|
| **Anomalies** : chaque constat avec sa criticité et ses raisons | **Parc informatique** : système, BitLocker, dernière connexion |
| ![Anomalies](docs/captures/02-anomalies.png) | ![Parc informatique](docs/captures/03-parc.png) |
| **Utilisateurs** : dormants, privilégiés, mots de passe sans expiration | **Entra ID** : MFA, rôles d'administration, invités, licences |
| ![Utilisateurs](docs/captures/04-utilisateurs.png) | ![Entra ID](docs/captures/05-entra-id.png) |
| **Serveurs de fichiers** : permissions NTFS à risque et correction proposée | **Criticités** : des règles de calcul entièrement réglables |
| ![Serveurs de fichiers](docs/captures/06-serveurs-fichiers.png) | ![Criticités](docs/captures/07-criticites.png) |
| **Sauvegarde et stockage** : taille de la base et conservation | **Export du journal** : GELF (Graylog) et Syslog |
| ![Sauvegarde et stockage](docs/captures/08-sauvegarde.png) | ![Export du journal](docs/captures/09-export-logs.png) |
| **Messagerie** : rapports par destinataire | **Audits** : un audit automatique chaque nuit |
| ![Messagerie](docs/captures/10-messagerie.png) | ![Audits](docs/captures/11-audits.png) |
| **Paramètres** : connexion Microsoft et à propos | **Journal** : qui a fait quoi, quand, depuis où |
| ![Paramètres](docs/captures/12-parametres.png) | ![Journal](docs/captures/13-journal.png) |

[Voir le tableau de bord complet](docs/captures/01-tableau-de-bord.png) · [La page de connexion](docs/captures/00-connexion.png)

## Et aussi

- Rapports par mail par destinataire (quotidien, hebdomadaire, mensuel ou seulement si les anomalies augmentent), envoyés par Microsoft 365 (Graph, limité à une seule boîte) ou SMTP
- Exports CSV et HTML interactifs (anomalies, utilisateurs, ordinateurs, Entra ID, serveurs de fichiers)
- Deux rôles, Lecteur et Administrateur, gérés dans Microsoft Entra ID ; les lecteurs ne voient jamais les détails sensibles
- Journal de toutes les actions (qui, quand, depuis où), avec recherche, export CSV et envoi vers Graylog ou tout SIEM (GELF ou Syslog)
- Page Stockage : taille de la base par type de données, conservation de l'historique et du journal, archives d'audit détaillées en option
- Sauvegarde chiffrée et import de toute la configuration, pour changer de serveur
- Certificat HTTPS demandé à votre autorité de certification interne, avec renouvellement automatique
- Compte administrateur local de secours, utilisable seulement depuis le serveur
- Interface en anglais et en français

## Démarrage rapide

### Prérequis

**Serveur VigieAD**
- Windows Server 2016 ou plus récent (Windows 10/11 pour un essai), membre du domaine, avec les droits d'administrateur local
- Le **.NET 10 Hosting Bundle de Microsoft, version 10.0.16 ou plus récente** : [dotnet.microsoft.com/download/dotnet/10.0](https://dotnet.microsoft.com/download/dotnet/10.0), colonne « ASP.NET Core Runtime », ligne « Windows », lien **Hosting Bundle**. À installer **après** IIS. Si IIS est absent, l'installeur de VigieAD l'active, puis vous demande d'installer le Hosting Bundle.
- Pour chaque domaine Active Directory : un compte de lecture standard (aucun droit d'administration) et l'accès aux contrôleurs de domaine en TCP 88 (Kerberos) et 389 (LDAP signé et chiffré)
- Pour la connexion Microsoft et l'audit Entra ID : un compte autorisé à créer des applications et à donner le consentement administrateur, et un accès HTTPS du serveur vers `login.microsoftonline.com` et `graph.microsoft.com`

**Serveurs de fichiers (agent facultatif)**
- Windows Server 2008 R2 SP1 ou plus récent, avec Windows PowerShell 5.1 et .NET Framework 4.5.2 ou plus récent
- Un flux HTTPS sortant (TCP 443) du serveur de fichiers vers le serveur VigieAD, rien en entrant
- Un certificat VigieAD approuvé par le serveur de fichiers et correspondant au nom du site (les certificats auto-signés sont refusés)

### Installation en 3 étapes

1. **Téléchargez** `Installer-VigieAD-v2.0.0.zip` depuis la [dernière version](../../releases/latest) et extrayez-le sur le serveur, par exemple dans `C:\Temp\VigieAD-Install`. Laissez le dossier `Bibliotheques` à côté du script.
2. **Lancez l'installeur** dans PowerShell **en administrateur** :
   ```powershell
   Get-ChildItem C:\Temp\VigieAD-Install -Recurse | Unblock-File
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force
   C:\Temp\VigieAD-Install\Installer-VigieAD.ps1
   ```
   Il vérifie chaque fichier par SHA-256, active IIS si besoin, installe VigieAD dans `C:\VigieAD` avec un certificat HTTPS provisoire et verrouille les droits du dossier.
3. **Ouvrez `https://localhost/` sur le serveur.** Choisissez le mot de passe du compte local `Admin`, puis suivez les pages pour connecter l'authentification Microsoft, ajouter vos domaines et, si vous le souhaitez, votre locataire Entra ID et vos serveurs de fichiers.

Remplacez le certificat provisoire par un certificat de votre autorité interne depuis la page **Certificat HTTPS**, ou passez `-CertificateThumbprint` à l'installeur.

### Mettre à jour

Téléchargez la nouvelle version et relancez l'installeur. Vos données et votre configuration (`C:\VigieAD\Donnees`) ne sont jamais modifiées.

**Vous venez d'une version 1.x ?** Les anciennes versions s'installaient dans `C:\AuditPlateforme`. L'installeur s'arrête sans rien changer si le site tourne depuis un autre dossier : lancez-le avec `-InstallRoot C:\AuditPlateforme` pour garder votre dossier actuel. Les agents de serveurs de fichiers installés avant la 2.0 utilisaient un compte local `svc-auditntfs` : lancez le bloc de retrait affiché sur la page de configuration **Serveurs de fichiers**, puis le nouveau script d'installation.

### Changer de serveur

Utilisez **Sauvegarde > Exporter** sur l'ancien serveur, installez VigieAD sur le nouveau, puis **Sauvegarde > Importer**. Les clés de chiffrement sont liées à la machine : copier le dossier `Donnees` seul ne suffit pas, c'est voulu. Les agents des serveurs de fichiers doivent être réinstallés une fois.

## À propos de l'agent des serveurs de fichiers

L'agent est un petit script PowerShell et une bibliothèque C# compilée sur le serveur au moment de l'installation. Il s'installe en collant un script généré par VigieAD, qui contient un code d'inscription à usage unique valable quelques heures.

- **Il tourne sous le compte `NT AUTHORITY\SYSTEM`**, par une tâche planifiée toutes les 5 minutes. C'est nécessaire pour lire les permissions de tous les dossiers, y compris ceux auxquels les administrateurs n'ont pas accès. En contrepartie, son dossier dans `Program Files` est réservé aux administrateurs et à SYSTEM, et l'installeur refuse de continuer si quelqu'un d'autre peut modifier les fichiers exécutés par SYSTEM.
- Il ne fait que **lire** les permissions. Il ne modifie rien sur le serveur et ne crée aucun compte.
- Il ne fait que des requêtes HTTPS **sortantes** vers VigieAD ; VigieAD ne se connecte jamais au serveur de fichiers.
- Chaque message est signé (HMAC) dans les deux sens. La plateforme peut seulement demander une analyse et envoyer la liste des dossiers à analyser, jamais du code ni des commandes. L'agent refuse les dossiers système et ceux de la base Active Directory.
- VigieAD affiche l'empreinte SHA-256 des fichiers de l'agent (`src/AuditPlateforme.Web/Agent`) : comparez-les avec ce dépôt avant l'installation.

## Sécurité

- HTTPS uniquement (HSTS), cookies sécurisés, protection CSRF sur tous les formulaires
- En-têtes de sécurité stricts : CSP sans ressource externe ni script en ligne, anti-iframe, aucun referrer
- Secrets chiffrés en base (ASP.NET Core Data Protection, clés protégées par DPAPI) et jamais réaffichés
- Dossier d'installation réservé aux administrateurs, à SYSTEM et à l'identité du pool IIS
- Installeur et bibliothèques tierces vérifiés par empreinte SHA-256 avant utilisation
- Les applications Microsoft s'authentifient par certificat (aucun secret client) ; l'envoi de mails est limité à une seule boîte grâce au RBAC Exchange pour les applications
- La première configuration et le compte de secours ne fonctionnent que depuis le serveur lui-même

Pour signaler une faille, merci d'ouvrir un [avis de sécurité privé](../../security/advisories/new) plutôt qu'un ticket public.

## État des tests

VigieAD est un projet personnel, conçu et piloté par Virgile PARAT de sa propre initiative. Il n'a été commandé par aucune entreprise et n'est lié à aucune. Il n'a été éprouvé que dans un seul environnement réel : testez-le d'abord sur un serveur non critique.

**Validé en conditions réelles** : installation et mises à jour sur IIS, audits AD multi-domaines chaque nuit, agent des serveurs de fichiers sous SYSTEM sur plusieurs serveurs Windows Server 2016 et plus récents, dont un contrôleur de domaine, jusqu'à la réception des résultats, audit Entra ID, rapports par mail envoyés par Microsoft 365, journal, certificat HTTPS délivré par une autorité AD CS interne.

**Testé uniquement sous Linux** (compilation, tests navigateur, simulateurs), **jamais sur un vrai serveur Windows ou un vrai locataire Microsoft** :
- les garde-fous de l'agent : arrêt de l'installeur si un autre compte peut modifier ses fichiers, exclusion des dossiers de la base AD et de SYSVOL sur un contrôleur de domaine, bloc de retrait sur un contrôleur de domaine
- l'agent sur Windows Server 2008 R2 (tâche planifiée par COM, parcours des dossiers)
- les archives d'audit et la page de stockage
- l'autorisation Exchange automatique (API bêta de Microsoft Graph) et les connexions séparées lecture/écriture pour la gestion des rôles Entra
- l'export GELF/Syslog depuis Windows (testé depuis Linux vers Graylog)
- le renouvellement automatique du certificat HTTPS (la délivrance fonctionne, aucun renouvellement n'a encore eu lieu)

Vos retours sur ces points sont les bienvenus dans les [Issues](../../issues).

## Compiler depuis la source

Prérequis : le [SDK .NET 10](https://dotnet.microsoft.com/download/dotnet/10.0).

```
dotnet publish src/AuditPlateforme.Web -c Release -o publish/Site
```

Les bibliothèques tierces sont téléchargées depuis nuget.org lors de la compilation.

| Dossier | Contenu |
|---|---|
| `src/AuditPlateforme.Web` | Application ASP.NET Core 10 (Razor Pages, LiteDB) |
| `src/AuditPlateforme.Web/Agent` | Agent des serveurs de fichiers, envoyé tel quel aux serveurs |
| `deploy` | Outils de génération du paquet d'installation |
| `tests` | Tests automatisés des règles de score et de la validation des saisies, lancés par GitHub Actions |
| `docs` | Captures d'écran et démo interactive |

## Licence

VigieAD est **à source disponible, et non open source**. Il est distribué sous la [licence PolyForm Internal Use 1.0.0](LICENSE) (texte officiel en anglais, seul à faire foi) :

- ✅ Vous pouvez utiliser VigieAD, et le modifier, gratuitement, pour le fonctionnement interne de votre organisation.
- ❌ Vous ne pouvez pas le redistribuer, modifié ou non, le vendre, ni le proposer comme service à d'autres.

Besoin d'autres conditions (par exemple pour intégrer VigieAD dans un produit ou un service infogéré) ? Contactez l'auteur via [www.virgile-parat.fr](https://www.virgile-parat.fr).

VigieAD redistribue des bibliothèques tierces sous leurs propres licences MIT : voir [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

## Contribuer

Les signalements de bugs et les idées sont les bienvenus dans les [Issues](../../issues). N'y mettez jamais de vrais noms, domaines, noms de serveurs, SID ou résultats d'audit de votre organisation.

Les pull requests ne sont pas acceptées pour l'instant : la licence ne permet pas à l'auteur de redistribuer le code d'autres personnes sans accord séparé. Ouvrez plutôt une issue pour proposer une idée.

---

Conçu et piloté par [Virgile PARAT](https://www.virgile-parat.fr), développé avec l'assistance de Claude (Anthropic).
