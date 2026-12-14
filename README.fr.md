<div align="center">

# VigieAD

**Votre Active Directory et vos serveurs de fichiers sous surveillance, chaque jour.**

[![Dernière version](https://img.shields.io/github/v/release/Virgile-sys/VigieAD?label=version)](../../releases/latest)
![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)
![Windows Server + IIS](https://img.shields.io/badge/Windows%20Server-IIS-0078D4)
![Aucun serveur de base de données](https://img.shields.io/badge/base-embarqu%C3%A9e-2EA44F)
[![Licence](https://img.shields.io/github/license/Virgile-sys/VigieAD?label=licence)](LICENSE)

[English](README.md) · **Français**

![Tableau de bord de VigieAD](docs/captures/01b-tableau-de-bord-haut.png)

</div>

VigieAD audite **chaque nuit** vos domaines Active Directory et les permissions NTFS de vos serveurs de fichiers. Il note chaque anomalie et vous montre **l'évolution de votre niveau de sécurité dans le temps**. Fini les scripts d'audit lancés une fois et jamais relancés : vous ouvrez une page web et vous voyez si la situation s'améliore ou se dégrade.

Il s'adresse aux administrateurs systèmes des petites et moyennes structures qui veulent une vision claire et honnête de leur annuaire, sans déployer un produit lourd.

## Pourquoi VigieAD ?

- **Prêt en quelques minutes.** Un seul installeur, lancé une fois en administrateur. Pas de SQL Server, pas d'agent payant, aucune dépendance au cloud. Il fonctionne même sur un serveur sans accès à Internet.
- **Des tendances, pas des photos.** Chaque audit est conservé sous forme de comptage quotidien des anomalies : vous pouvez prouver les progrès accomplis, domaine par domaine.
- **Des constats exploitables.** Chaque anomalie a une criticité, un score et une explication en clair.
- **Tout se configure dans le navigateur.** Domaines, serveurs de fichiers, comptes de service, messagerie, certificats : tout se règle dans l'interface web, et l'ensemble de la configuration s'exporte en un fichier chiffré pour changer de serveur.
- **Sécurisé dès la conception.** Authentification unique Microsoft Entra ID, secrets chiffrés et installation IIS durcie (détails plus bas).

## Ce qui est contrôlé

**Comptes utilisateurs**
- Comptes dormants, jamais utilisés depuis leur création, expirés mais toujours actifs
- Mots de passe qui n'expirent jamais, non requis ou non renouvelés depuis trop longtemps
- Comptes à privilèges (AdminCount) dormants, situés hors des OU d'administration, ou désactivés mais encore membres de groupes à privilèges
- Faiblesses Kerberos : comptes « kerberoastables » (SPN sur un utilisateur), AS-REP Roasting (pré-authentification désactivée), délégation non contrainte
- Utilisation du compte Administrateur intégré (RID 500)

**Ordinateurs**
- Absence de clé de récupération BitLocker dans l'AD
- Systèmes d'exploitation obsolètes ou en fin de support
- Postes inactifs (aucune connexion récente), avec des seuils réglables

**Serveurs de fichiers (NTFS)**
- Droits explicites accordés à des utilisateurs plutôt qu'à des groupes
- Droits accordés à des comptes ordinateurs
- Droits accordés à des comptes d'un autre domaine, non approuvé
- SID orphelins (comptes supprimés encore présents dans les ACL)
- Analyse depuis la plateforme ou par un agent local léger, déployé sur le serveur de fichiers avec un script à usage unique

Chaque règle et chaque seuil se règlent depuis l'interface.

## Captures d'écran

*Toutes les captures utilisent des données entièrement fictives.*

| | |
|---|---|
| **Anomalies** : chaque constat avec sa criticité et ses raisons | **Parc informatique** : système, BitLocker, dernière connexion |
| ![Anomalies](docs/captures/02-anomalies.png) | ![Parc informatique](docs/captures/03-parc.png) |
| **Utilisateurs** : comptes dormants, privilégiés, mots de passe sans expiration | **Serveurs de fichiers** : permissions NTFS à risque |
| ![Utilisateurs](docs/captures/04-utilisateurs.png) | ![Permissions NTFS](docs/captures/05-ntfs.png) |
| **Criticités** : des règles de calcul entièrement réglables | **Audits** : un audit automatique chaque nuit |
| ![Criticités](docs/captures/06-criticites.png) | ![Audits](docs/captures/07-audits.png) |

[Voir le tableau de bord complet](docs/captures/01-tableau-de-bord.png)

## Et aussi

- Rapports quotidiens par mail
- Exports CSV des anomalies, exports CSV et HTML des utilisateurs et des ordinateurs
- Deux rôles, Lecteur et Administrateur, gérés dans Microsoft Entra ID
- Journal de toutes les modifications de configuration (qui, quand, depuis où)
- Certificat HTTPS demandé à votre autorité de certification interne, avec renouvellement automatique
- Compte administrateur local de secours si l'authentification unique est indisponible
- Interface en français et en anglais

## Démarrage rapide

### Prérequis

- Windows Server 2016 ou plus récent (ou Windows 10/11 pour un essai), membre du domaine
- Les droits d'administrateur local sur ce serveur
- Le **.NET 10 Hosting Bundle** de Microsoft : [dotnet.microsoft.com/download/dotnet/10.0](https://dotnet.microsoft.com/download/dotnet/10.0), colonne « ASP.NET Core Runtime », ligne « Windows », lien **Hosting Bundle**. À installer **après** IIS. Si IIS est absent, l'installeur de VigieAD l'active, puis vous indique d'installer le Hosting Bundle.
- Pour l'authentification unique : un compte autorisé à créer une application dans Microsoft Entra ID

### Installation en 3 étapes

1. **Téléchargez** le fichier `.zip` de la [dernière version](../../releases/latest) et extrayez-le sur le serveur, par exemple dans `C:\Temp\VigieAD`.
2. **Lancez l'installeur** dans PowerShell **en administrateur** :
   ```powershell
   cd C:\Temp\VigieAD
   Get-ChildItem -Recurse | Unblock-File
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force
   .\Installer-*.ps1
   ```
   Il active IIS si besoin, crée le site HTTPS dans `C:\AuditPlateforme` avec un certificat provisoire et verrouille les droits du dossier.
3. **Ouvrez `https://localhost/` sur le serveur** et suivez l'assistant. Il crée l'application dans Entra ID, puis vous guide pour déclarer vos domaines et vos serveurs de fichiers.

Vous pourrez ensuite remplacer le certificat provisoire par un certificat de votre autorité interne, depuis la page **Certificat HTTPS**.

### Mettre à jour

Téléchargez la nouvelle version et relancez l'installeur. Vos données et votre configuration (`C:\AuditPlateforme\Donnees`) ne sont jamais modifiées.

### Changer de serveur

Sur l'ancien serveur, utilisez **Sauvegarde > Exporter**. Installez VigieAD sur le nouveau serveur, faites l'assistant, puis **Sauvegarde > Importer**. Les clés de chiffrement sont liées à la machine : copier le dossier `Donnees` seul ne suffit pas, c'est voulu.

## Sécurité

- HTTPS uniquement (HSTS), cookies sécurisés, protection CSRF sur tous les formulaires
- En-têtes de sécurité stricts : CSP sans ressource externe ni script en ligne, anti-iframe, aucun referrer
- Secrets chiffrés en base (ASP.NET Core Data Protection, clés protégées par DPAPI) et jamais réaffichés
- Dossier d'installation réservé aux administrateurs, à SYSTEM et à l'identité du pool IIS
- Paquet d'installation et bibliothèques tierces vérifiés par empreinte SHA-256 avant utilisation
- L'assistant d'installation n'est accessible que depuis le serveur lui-même

Pour signaler une faille, merci d'ouvrir un [avis de sécurité privé](../../security/advisories/new) plutôt qu'un ticket public.

## Compiler depuis la source

Prérequis : le [SDK .NET 10](https://dotnet.microsoft.com/download/dotnet/10.0).

```
dotnet publish src/AuditPlateforme.Web -c Release -o publish/Site
```

Les bibliothèques tierces sont téléchargées automatiquement depuis nuget.org.

| Dossier | Contenu |
|---|---|
| `src/AuditPlateforme.Web` | Application ASP.NET Core 10 (Razor Pages, LiteDB) |
| `deploy` | Outils de génération du paquet d'installation |
| `docs` | Captures d'écran |

## Contribuer

Les signalements de bugs et les idées sont les bienvenus dans les [Issues](../../issues). N'y mettez jamais de vrais noms, domaines, noms de serveurs ou résultats d'audit de votre organisation.

## Licence

Voir le fichier [LICENSE](LICENSE).
