<div align="center">

<img src="src/AuditPlateforme.Web/wwwroot/images/vigiead-96.png" alt="VigieAD" width="96" height="96">

# VigieAD

**Keep a daily eye on Active Directory, Entra ID and your file servers.**

[![Latest release](https://img.shields.io/github/v/release/Virgile-sys/VigieAD?label=release)](../../releases/latest)
![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)
![Windows Server + IIS](https://img.shields.io/badge/Windows%20Server-IIS-0078D4)
![Embedded database](https://img.shields.io/badge/database-embedded-2EA44F)
[![License: PolyForm Internal Use 1.0.0](https://img.shields.io/badge/license-PolyForm%20Internal%20Use%201.0.0-orange)](LICENSE)

**English** · [Français](README.fr.md)

[**Try the interactive demo**](https://virgile-sys.github.io/VigieAD/demo/) · [Download](../../releases/latest) · [Screenshots](#screenshots)

![VigieAD dashboard](docs/captures/en/01b-tableau-de-bord-haut.png)

</div>

VigieAD audits your **Active Directory domains**, your **Microsoft Entra ID tenant** and the **NTFS permissions of your file servers** every night. It scores every finding, explains it in plain language and shows **how your security posture evolves over time**, domain by domain and server by server.

No more one-off audit scripts that nobody runs again: you open a web page and see whether things are getting better or worse.

It is built for system administrators of small and mid-sized organisations who want a clear, honest picture of their directory without deploying a heavyweight product.

## Why VigieAD?

- **Ready in minutes.** One installer, run once as administrator. No SQL Server, no paid agent, no cloud service of ours. It works on a server with no Internet access.
- **Trends, not snapshots.** Every audit is kept as a daily count of anomalies, so you can show the progress made.
- **Actionable findings.** Each anomaly has a criticality, a score, a plain-language reason and, for file permissions, a suggested fix.
- **Read-only by design.** VigieAD never changes anything in Active Directory, Entra ID or your file servers.
- **Configured from the browser.** Domains, tenant, file servers, mail, certificates, retention: everything is set up in the web interface, and the whole configuration can be exported to an encrypted file.
- **Secure by design.** Microsoft Entra ID single sign-on, encrypted secrets, hardened IIS setup, signed agent messages (details below).

## Why this project?

Checking a directory often means going from one console to another: Active Directory, Entra ID, file servers. And a one-off audit says nothing about what changes the next day. Yet a single mistake by a contractor or a team member (an overly broad permission, a forgotten privileged account) is enough to open a gap.

VigieAD was born from that need: bring this information together in one place, check it every night and send an email when the number of anomalies goes up.

**What about PingCastle or Purple Knight?** They are excellent assessment tools and go deeper on some risks specific to Active Directory, such as domain trusts. Their free editions run on demand and give a point-in-time picture; continuous monitoring comes with paid offerings from their vendors. VigieAD is complementary: free for your organisation's internal use and lightweight (one IIS site and an embedded database, no SQL Server), it tracks changes day by day and also covers the NTFS permissions of file servers.

## What it checks

**Active Directory user accounts**
- Dormant accounts, accounts never used since their creation, expired accounts still enabled
- Passwords that never expire, are not required, or have not been changed for too long
- Privileged accounts (AdminCount) that are dormant, outside admin OUs, or disabled but still in privileged groups
- Kerberos weaknesses: kerberoastable accounts (SPN on a user), AS-REP roasting, unconstrained delegation, RC4/DES-only accounts
- Built-in Administrator account (RID 500) usage

**Computers**
- Missing BitLocker recovery key in Active Directory
- Obsolete or end-of-life operating systems, per OS family
- Stale computers, with configurable thresholds for workstations and servers

**Microsoft Entra ID (read-only, Microsoft Graph)**
- Administrators without MFA or protected only by SMS, call or email
- Administrators synchronised from on-premises AD, guest administrators, too many or a single Global Administrator
- Dormant accounts and dormant administrators, accounts disabled in AD but still enabled in Entra ID
- Licences assigned to disabled or blocked accounts, shared mailboxes, rooms and equipment that can sign in
- Emergency (break-glass) accounts can be declared so they are never reported as dormant

**File servers (NTFS)**
- Full control open to almost everyone, or full control / permission management given to very broad groups
- Explicit permissions granted to individual users instead of groups, or to computer accounts
- Permissions granted to accounts from another, non-approved domain
- Orphaned SIDs (deleted accounts still present in ACLs), with well-known SIDs translated to names
- Shares detected automatically, on-demand scans, new findings highlighted, suggested `icacls` commands

Every rule, score and threshold can be tuned from the **Criticality** pages.

## Screenshots

*All screenshots use entirely fictitious data (Contoso, Fabrikam).*

| | |
|---|---|
| **Anomalies**: every finding with its criticality and reasons | **Computers**: OS, BitLocker, last logon |
| ![Anomalies](docs/captures/en/02-anomalies.png) | ![Computers](docs/captures/en/03-parc.png) |
| **Users**: dormant, privileged, non-expiring passwords | **Entra ID**: MFA, admin roles, guests, licences |
| ![Users](docs/captures/en/04-utilisateurs.png) | ![Entra ID](docs/captures/en/05-entra-id.png) |
| **File servers**: risky NTFS permissions and suggested fix | **Criticality**: fully adjustable scoring rules |
| ![File servers](docs/captures/en/06-serveurs-fichiers.png) | ![Criticality](docs/captures/en/07-criticites.png) |
| **Backup & storage**: database size and retention | **Log export**: GELF (Graylog) and Syslog |
| ![Backup & storage](docs/captures/en/08-sauvegarde.png) | ![Log export](docs/captures/en/09-export-logs.png) |
| **Email**: reports per recipient | **Audits**: automatic audit every night |
| ![Email](docs/captures/en/10-messagerie.png) | ![Audits](docs/captures/en/11-audits.png) |
| **Settings**: Microsoft sign-in and about | **Activity log**: who did what, when, from where |
| ![Settings](docs/captures/en/12-parametres.png) | ![Activity log](docs/captures/en/13-journal.png) |

[See the full dashboard](docs/captures/en/01-tableau-de-bord.png) · [The sign-in page](docs/captures/en/00-connexion.png)

## More features

- Email reports per recipient (daily, weekly, monthly or only when anomalies increase), sent through Microsoft 365 (Graph, limited to one mailbox) or SMTP
- CSV and interactive HTML exports (anomalies, users, computers, Entra ID, file servers)
- Two roles, Reader and Administrator, managed in Microsoft Entra ID; readers never see sensitive details
- Audit log of every action (who, when, from where), with search, CSV export and forwarding to Graylog or any SIEM (GELF or Syslog)
- Storage page: database size per data type, retention of history and logs, optional detailed audit archives
- Encrypted backup and import of the whole configuration, to move to another server
- HTTPS certificate requested from your internal certification authority, with automatic renewal
- Local break-glass administrator account, usable only from the server itself
- English and French interface

## Quick start

### Requirements

**VigieAD server**
- Windows Server 2016 or later (Windows 10/11 for a trial), joined to the domain, with local administrator rights
- The Microsoft **.NET 10 Hosting Bundle, version 10.0.16 or later**: [dotnet.microsoft.com/download/dotnet/10.0](https://dotnet.microsoft.com/download/dotnet/10.0), column "ASP.NET Core Runtime", row "Windows", link **Hosting Bundle**. Install it **after** IIS. If IIS is missing, the VigieAD installer enables it and then asks you to install the Hosting Bundle.
- For each Active Directory domain: a standard read account (no admin rights needed) and access to the domain controllers on TCP 88 (Kerberos) and 389 (LDAP, signed and sealed)
- For Microsoft sign-in and the Entra ID audit: an account allowed to register applications and grant admin consent, and HTTPS access from the server to `login.microsoftonline.com` and `graph.microsoft.com`

**File servers (optional agent)**
- Windows Server 2008 R2 SP1 or later, with Windows PowerShell 5.1 and .NET Framework 4.5.2 or later
- Outbound HTTPS (TCP 443) from the file server to the VigieAD server, nothing inbound
- A VigieAD certificate trusted by the file server, matching the site name (self-signed certificates are refused)

### Install in 3 steps

1. **Download** `Installer-VigieAD-v2.0.0.zip` from the [latest release](../../releases/latest) and extract it on the server, for example to `C:\Temp\VigieAD-Install`. Keep the `Bibliotheques` folder next to the script.
2. **Run the installer** in PowerShell **as administrator**:
   ```powershell
   Get-ChildItem C:\Temp\VigieAD-Install -Recurse | Unblock-File
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force
   C:\Temp\VigieAD-Install\Installer-VigieAD.ps1
   ```
   It checks every file by SHA-256, enables IIS if needed, installs VigieAD in `C:\VigieAD` with a temporary HTTPS certificate and locks down the folder permissions.
3. **Open `https://localhost/` on the server.** Choose the password of the local `Admin` account, then follow the pages to connect Microsoft sign-in, add your domains and, if you wish, your Entra ID tenant and file servers.

Replace the temporary certificate with one from your internal CA from the **HTTPS certificate** page, or pass `-CertificateThumbprint` to the installer.

### Update

Download the new release and run the installer again. Your data and configuration (`C:\VigieAD\Donnees`) are never touched.

**Coming from 1.x?** Older versions installed to `C:\AuditPlateforme`. The installer stops without changing anything if the site runs from another folder: run it with `-InstallRoot C:\AuditPlateforme` to keep your current folder. File server agents installed before 2.0 used a local `svc-auditntfs` account: run the removal block shown on the **File servers** configuration page, then the new install script.

### Move to another server

Use **Backup > Export** on the old server, install VigieAD on the new one, then **Backup > Import**. Encryption keys are bound to the machine, so copying the `Donnees` folder alone is not enough: this is intentional. File server agents must be installed again once.

## About the file server agent

The agent is a small PowerShell script and a C# library compiled on the server at install time. It is installed by pasting a script generated by VigieAD, which contains a one-time enrolment code valid a few hours.

- **It runs as `NT AUTHORITY\SYSTEM`**, through a scheduled task every 5 minutes. This is needed to read every folder's permissions, including folders where administrators have no access. In exchange, its folder in `Program Files` is locked to Administrators and SYSTEM, and the installer refuses to continue if anyone else can change the files that SYSTEM runs.
- It only **reads** permissions. It changes nothing on the server and creates no account.
- It only makes **outbound** HTTPS requests to VigieAD; VigieAD never connects to the file server.
- Every message is signed (HMAC) in both directions. The platform can only ask for a scan and send the list of folders to scan, never code or commands. The agent refuses system folders and Active Directory database folders.
- VigieAD shows the SHA-256 of the agent files (`src/AuditPlateforme.Web/Agent`): compare them with this repository before installing.

## Security

- HTTPS only (HSTS), secure cookies, CSRF protection on every form
- Strict security headers: Content Security Policy with no external resources and no inline scripts, anti-framing, no referrer
- Secrets encrypted at rest (ASP.NET Core Data Protection, keys protected by DPAPI) and never displayed again
- Installation folder restricted to administrators, SYSTEM and the IIS application pool identity
- Installer and third-party libraries checked by SHA-256 before use
- Microsoft applications use certificate authentication (no client secret); sending mail is limited to a single mailbox through Exchange RBAC for Applications
- First setup and the break-glass account only work from the server itself

To report a vulnerability, please open a [private security advisory](../../security/advisories/new) rather than a public issue.

## Testing status

VigieAD is a personal project, designed and led by Virgile PARAT on his own initiative. It was not commissioned by, and is not affiliated with, any company. It has only been proven in one real environment, so please test it on a non-critical server first.

**Validated in real conditions**: installation and updates on IIS, nightly multi-domain AD audits, the file server agent running as SYSTEM on several Windows Server 2016+ servers, including a domain controller, up to the results, the Entra ID audit, email reports sent through Microsoft 365, activity log, HTTPS certificate issued by an internal AD CS authority.

**Only tested on Linux** (builds, browser tests, simulators), **never on a real Windows server or Microsoft tenant**:
- the agent's safeguards: the installer stopping when another account can change the agent's files, the exclusion of the AD database and SYSVOL folders on a domain controller, the removal block on a domain controller
- the agent on Windows Server 2008 R2 (scheduled task through COM, folder enumeration)
- audit archives and the storage page
- the automatic Exchange mailbox authorization (Microsoft Graph beta API) and the separate read/write sign-ins used for Entra role management
- GELF/Syslog export from Windows (tested from Linux against Graylog)
- the automatic renewal of the HTTPS certificate (issuance works, no renewal has happened yet)

Feedback on any of these is very welcome in [Issues](../../issues).

## Build from source

Requirement: the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0).

```
dotnet publish src/AuditPlateforme.Web -c Release -o publish/Site
```

Third-party libraries are restored from nuget.org at build time.

| Folder | Content |
|---|---|
| `src/AuditPlateforme.Web` | ASP.NET Core 10 application (Razor Pages, LiteDB) |
| `src/AuditPlateforme.Web/Agent` | File server agent, sent as is to the file servers |
| `deploy` | Tools that build the installation package |
| `tests` | Automated tests of the scoring rules and input validation, run by GitHub Actions |
| `docs` | Screenshots and interactive demo |

## License

VigieAD is **source-available, not open source**. It is licensed under the [PolyForm Internal Use License 1.0.0](LICENSE):

- ✅ You may use VigieAD, and modify it, for the internal business operations of your organisation, free of charge.
- ❌ You may not distribute it, modified or not, sell it, or offer it as a service to others.

Need other terms (for example to integrate VigieAD in a product or a managed service)? Contact the author through [www.virgile-parat.fr](https://www.virgile-parat.fr).

VigieAD redistributes third-party libraries under their own MIT licenses: see [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

## Contributing

Bug reports and ideas are welcome in [Issues](../../issues). Please never post real names, domains, server names, SIDs or audit results from your organisation.

Pull requests are not accepted for now: the license does not let the author redistribute other people's code without a separate agreement. Open an issue to discuss an idea instead.

---

Designed and led by [Virgile PARAT](https://www.virgile-parat.fr), developed with the assistance of Claude (Anthropic).
