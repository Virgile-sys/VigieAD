<div align="center">

# VigieAD

**Keep a daily eye on your Active Directory and file servers.**

[![Latest release](https://img.shields.io/github/v/release/Virgile-sys/VigieAD?label=release)](../../releases/latest)
![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)
![Windows Server + IIS](https://img.shields.io/badge/Windows%20Server-IIS-0078D4)
![No database server](https://img.shields.io/badge/database-embedded-2EA44F)
[![License](https://img.shields.io/github/license/Virgile-sys/VigieAD)](LICENSE)

**English** · [Français](README.fr.md)

![VigieAD dashboard](docs/captures/en/01b-tableau-de-bord-haut.png)

</div>

VigieAD audits your Active Directory domains and the NTFS permissions of your file servers **every night**, scores every finding, and shows you **how your security posture evolves over time**. No more one-off audit scripts that nobody re-runs: you open a web page and see whether things are getting better or worse.

It is built for system administrators of small and mid-sized organisations who want a clear, honest picture of their directory without deploying a heavyweight product.

## Why VigieAD?

- **Ready in minutes.** One installer, run once as administrator. No SQL Server, no agent to buy, no cloud dependency. It even works on a server with no Internet access.
- **Trends, not snapshots.** Every audit is kept as a daily count of anomalies, so you can prove the progress made, domain by domain.
- **Actionable findings.** Each anomaly comes with a criticality, a score and a plain-language reason.
- **Configured from the browser.** Domains, file servers, service accounts, mail, certificates: everything is set up in the web interface, and the whole configuration can be exported to an encrypted file to move to another server.
- **Secure by design.** Microsoft Entra ID single sign-on, encrypted secrets and a hardened IIS setup (details below).

## What it checks

**User accounts**
- Dormant accounts, accounts never used since their creation, expired accounts that are still enabled
- Passwords that never expire, that are not required, or that have not been changed for too long
- Privileged accounts (AdminCount) that are dormant, located outside admin OUs, or disabled but still members of privileged groups
- Kerberos weaknesses: kerberoastable accounts (SPN on a user), AS-REP roasting (pre-authentication disabled), unconstrained delegation
- Built-in Administrator account (RID 500) usage

**Computers**
- Missing BitLocker recovery key in Active Directory
- Obsolete or end-of-life operating systems
- Stale computers (no recent logon), with configurable thresholds

**File servers (NTFS)**
- Explicit permissions granted to individual users instead of groups
- Permissions granted to computer accounts
- Permissions granted to accounts from another, non-approved domain
- Orphaned SIDs (deleted accounts still present in ACLs)
- Scans run from the platform or through a lightweight local agent, deployed on the file server with a one-time script

Every rule and threshold can be tuned from the interface.

## Screenshots

*All screenshots use entirely fictitious data.*

| | |
|---|---|
| **Anomalies**: every finding with its criticality and reasons | **Computers**: OS, BitLocker, last logon |
| ![Anomalies](docs/captures/en/02-anomalies.png) | ![Computers](docs/captures/en/03-parc.png) |
| **Users**: dormant, privileged, non-expiring passwords | **File servers**: risky NTFS permissions |
| ![Users](docs/captures/en/04-utilisateurs.png) | ![NTFS permissions](docs/captures/en/05-ntfs.png) |
| **Criticality**: fully adjustable scoring rules | **Audits**: automatic audit every night |
| ![Criticality](docs/captures/en/06-criticites.png) | ![Audits](docs/captures/en/07-audits.png) |

[See the full dashboard](docs/captures/en/01-tableau-de-bord.png)

## More features

- Daily email reports
- CSV exports of anomalies, CSV and HTML exports of users and computers
- Two roles, Reader and Administrator, managed through Microsoft Entra ID
- Audit log of every configuration change (who, when, from where)
- HTTPS certificate requested from your internal certification authority, with automatic renewal
- Local break-glass administrator account if single sign-on is unavailable
- Interface available in French and English

## Quick start

### Requirements

- Windows Server 2016 or later (or Windows 10/11 for a trial), joined to the domain
- Local administrator rights on that server
- The Microsoft **.NET 10 Hosting Bundle**: [dotnet.microsoft.com/download/dotnet/10.0](https://dotnet.microsoft.com/download/dotnet/10.0), column "ASP.NET Core Runtime", row "Windows", link **Hosting Bundle**. Install it **after** IIS. If IIS is missing, the VigieAD installer enables it for you and then tells you to install the Hosting Bundle.
- For single sign-on: an account allowed to register an application in Microsoft Entra ID

### Install in 3 steps

1. **Download** the `.zip` file of the [latest release](../../releases/latest) and extract it on the server, for example to `C:\Temp\VigieAD`.
2. **Run the installer** in PowerShell **as administrator**:
   ```powershell
   cd C:\Temp\VigieAD
   Get-ChildItem -Recurse | Unblock-File
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force
   .\Installer-*.ps1
   ```
   It enables IIS if needed, creates the HTTPS site in `C:\AuditPlateforme` with a temporary certificate, and locks down the folder permissions.
3. **Open `https://localhost/` on the server** and follow the setup wizard. It registers the application in Entra ID, then guides you through adding your domains and file servers.

You can then replace the temporary certificate with one from your internal CA, from the **HTTPS certificate** page.

### Update

Download the new release and run the installer again. Your data and configuration (`C:\AuditPlateforme\Donnees`) are never touched.

### Move to another server

On the old server, use **Backup > Export**. Install VigieAD on the new server, complete the wizard, then **Backup > Import**. Encryption keys are bound to the machine, so copying the `Donnees` folder alone is not enough. This is intentional.

## Security

- HTTPS only (HSTS), secure cookies, CSRF protection on every form
- Strict security headers: Content Security Policy with no external resources and no inline scripts, anti-framing, no referrer
- Secrets encrypted at rest (ASP.NET Core Data Protection, keys protected by DPAPI) and never displayed again
- Installation folder restricted to administrators, SYSTEM and the IIS application pool identity
- Installer package and third-party libraries verified by SHA-256 before use
- The setup wizard is only reachable from the server itself

To report a vulnerability, please open a [private security advisory](../../security/advisories/new) rather than a public issue.

## Build from source

Requirement: the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0).

```
dotnet publish src/AuditPlateforme.Web -c Release -o publish/Site
```

Third-party libraries are restored automatically from nuget.org.

| Folder | Content |
|---|---|
| `src/AuditPlateforme.Web` | ASP.NET Core 10 application (Razor Pages, LiteDB) |
| `deploy` | Tools that build the installation package |
| `docs` | Screenshots |

## Contributing

Bug reports and ideas are welcome in [Issues](../../issues). Please never include real names, domains, server names or audit results from your organisation in an issue.

## License

See [LICENSE](LICENSE).
