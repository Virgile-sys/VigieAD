# VigieAD: local NTFS scan agent (v1.1) for server __SERVEUR__.
# Generated on __GENERE__. Contains a single-use enrollment code, valid until __EXPIRE__.
# Treat it like a password: do not send it by email, delete it after use.
# Paste it once into PowerShell opened AS ADMINISTRATOR on __SERVEUR__.
& {
# Prerequisites first, before any change. This block also runs under Windows PowerShell 2.0 (Windows Server 2008 R2 out of the box).
$versionPs = [version]'1.0'
if ($PSVersionTable) { $versionPs = $PSVersionTable.PSVersion }
$releaseNet = 0
try { $releaseNet = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch { }
$versionOs = [Environment]::OSVersion.Version
$psOk = ($versionPs.Major -gt 5) -or ($versionPs.Major -eq 5 -and $versionPs.Minor -ge 1)
$netOk = $releaseNet -ge 379893
if (-not ($psOk -and $netOk)) {
    $netTexte = 'not installed'
    if ($releaseNet -ge 528040) { $netTexte = '4.8 or later' } elseif ($releaseNet -ge 461808) { $netTexte = '4.7.2' } elseif ($releaseNet -ge 393295) { $netTexte = '4.6 to 4.7.1' } elseif ($releaseNet -ge 379893) { $netTexte = '4.5.2' } elseif ($releaseNet -gt 0) { $netTexte = '4.5 or 4.5.1' }
    Write-Host 'The VigieAD agent needs Windows PowerShell 5.1 and .NET Framework 4.5.2 or later. Nothing was changed on this server.' -ForegroundColor Red
    Write-Host ('Found: Windows PowerShell ' + $versionPs + ', .NET Framework ' + $netTexte + ', Windows ' + $versionOs + '.')
    Write-Host 'To fix it:' -ForegroundColor Yellow
    $etape = 1
    if ($versionOs.Major -eq 6 -and $versionOs.Minor -eq 0) {
        Write-Host '  Windows Server 2008 (not R2) cannot get PowerShell 5.1: the agent cannot run on this server.' -ForegroundColor Red; return }
    if ($versionOs.Major -eq 6 -and $versionOs.Minor -eq 1 -and $versionOs.Build -lt 7601) {
        Write-Host "  $etape. Install Service Pack 1 for Windows Server 2008 R2, then restart."; $etape++ }
    if (-not $netOk) {
        Write-Host "  $etape. Install .NET Framework 4.8: https://dotnet.microsoft.com/download/dotnet-framework/net48 , then restart."; $etape++ }
    if (-not $psOk) {
        Write-Host "  $etape. Install Windows Management Framework 5.1 (it contains PowerShell 5.1): https://www.microsoft.com/download/details.aspx?id=54616"
        Write-Host '     Windows Server 2008 R2: file Win7AndW2K8R2-KB3191566-x64.zip, extract it and run the .msu file. Windows Server 2012 R2: Win8.1AndW2K12R2-KB3191564-x64.msu, Windows Server 2012: W2K12-KB3191565-x64.msu. Then restart.'; $etape++ }
    Write-Host "  $etape. Open a NEW PowerShell window as administrator (not 'powershell -Version 2'), check that `$PSVersionTable.PSVersion shows 5.1, then run this script again."
    Write-Host '  The enrollment code was not used: it stays valid until its expiry date (otherwise generate a new script from the platform).'
    return
}
$ErrorActionPreference = 'Stop'
$Attendu   = '__SERVEUR__'
$Url       = '__URL__'
$IdServeur = '__ID__'
$Code      = '__CODE__'
$NomCompte = 'svc-auditntfs'   # account of agent versions before 1.3.0 (checked, never created)
# 64-bit Program Files even from a 32-bit console (ProgramW6432), never "Program Files (x86)".
$ProgrammesDir = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$Dossier   = Join-Path $ProgrammesDir 'VigieAD\Agent'
# Previous locations (ProgramData), removed at install.
$AnciensDossiers = (Join-Path $env:ProgramData 'AuditPlateforme\Agent'), (Join-Path $env:ProgramData 'VigieAD\Agent')
$NomTache  = 'VigieAD - File server agent'
$AnciennesTaches = 'AuditPlateforme - Agent NTFS', 'AuditPlateforme - Scan NTFS'

function Step([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }
# Task Scheduler COM API: present on every supported Windows (the ScheduledTasks module does not exist on Windows Server 2008 R2).
function Get-Planificateur { $s = New-Object -ComObject Schedule.Service; $s.Connect(); return $s }
function Remove-Tache([string]$nom) {
    $racine = (Get-Planificateur).GetFolder('\')
    $tache = $null
    try { $tache = $racine.GetTask($nom) } catch { return }
    try { $tache.Stop(0) } catch { }
    $racine.DeleteTask($nom, 0)
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Open PowerShell as administrator, then paste this script again.' -ForegroundColor Red; return }
# The task runs as SYSTEM on every server (domain controllers included): no account is created and no local right changed.
# An enabled account of an older agent version (svc-auditntfs, with backup rights) must be removed first: the removal block
# of the platform does it (Configuration > NTFS servers > Remove the agent). Checked before any change.
$ancienCompte = $null
try { $ancienCompte = [ADSI]"WinNT://$env:COMPUTERNAME/$NomCompte,user"; $null = $ancienCompte.psbase.RefreshCache() } catch { $ancienCompte = $null }
if ($ancienCompte -and -not ([int]$ancienCompte.psbase.InvokeGet('UserFlags') -band 0x2)) {
    Write-Host "The account $NomCompte of an older agent version still exists (with its local rights). Nothing was changed." -ForegroundColor Red
    Write-Host 'Run the removal block first (VigieAD > Configuration > NTFS servers > Remove the agent from a server), then this script again.'
    return }
$court = $Attendu.Split('.')[0]
if ($env:COMPUTERNAME -ne $court) {
    Write-Host "This script is meant for server $Attendu, not for $env:COMPUTERNAME. Stopping." -ForegroundColor Red; return }

$Source = @'
__SOURCE__
'@
# Compiled once to AuditAgent.dll: the scheduled task loads this DLL without recompiling on each run.
$tmpDll = Join-Path $env:TEMP ('vigiead-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpDll | Out-Null
# The temporary folder is always deleted at the end, even when the installation stops (finally at the end of the script).
try {
$Dll = Join-Path $tmpDll 'AuditAgent.dll'
Add-Type -TypeDefinition $Source -ReferencedAssemblies System.Security -OutputAssembly $Dll -OutputType Library
# Loaded from its bytes: the temporary file stays unlocked and can be deleted.
if (-not ('AuditAgent.Outils' -as [type])) { $null = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($Dll)) }
if ([AuditAgent.Outils]::Version -ne '1.3.1') {
    Write-Host 'An older agent version is already loaded in this window: open a NEW PowerShell window as administrator and paste the script again.' -ForegroundColor Red; return }
[AuditAgent.Outils]::Initialiser()

Step 'Connection to the platform'
try { $r = [AuditAgent.Outils]::Requete("$Url/api/agent/ping", 'GET', [NullString]::Value, $null) }
catch { $err = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
        if ([AuditAgent.Outils]::TlsCause) { Write-Host "Certificate of the platform refused ($Url): $($err.Message)" -ForegroundColor Red }
        else { Write-Host "Platform unreachable ($Url): $($err.GetType().Name): $($err.Message)" -ForegroundColor Red }
        $web = $_.Exception
        while ($web -and $web -isnot [System.Net.WebException]) { $web = $web.InnerException }
        if ([AuditAgent.Outils]::TlsCause) {
            # The network works: only the certificate is refused. The strict check stays: nothing is installed or accepted here.
            Write-Host 'The network and the firewall work: this server reached the platform, but refused its HTTPS certificate.' -ForegroundColor Yellow
            switch ([AuditAgent.Outils]::TlsCause) {
                'autorite' {
                    Write-Host "Cause: this server does not trust the certification authority `"$([AuditAgent.Outils]::TlsAutorite)`" (usually the internal PKI of another domain or forest)."
                    Write-Host 'To fix it (once per server, or for all servers of this domain with a GPO):'
                    # Two roots can carry the same name: always take the one from the chain of the certificate the site really uses.
                    Write-Host '  1. On the VigieAD server, open certlm.msc > Personal > Certificates, open the certificate of the site (the one bound to HTTPS in IIS) > Certification Path tab.'
                    Write-Host '     Select the top authority > View Certificate > Details > Copy to File (DER .cer). Do the same for an intermediate authority, if there is one. Do not pick a root by its name: two roots can have the same name.'
                    if ([AuditAgent.Outils]::TlsAutoriteEmpreinte) { Write-Host "     The right root has this thumbprint: $([AuditAgent.Outils]::TlsAutoriteEmpreinte)" }
                    if ([AuditAgent.Outils]::TlsAutoriteCle) { Write-Host "     The right authority has this Subject Key Identifier: $([AuditAgent.Outils]::TlsAutoriteCle)" }
                    Write-Host '  2. Copy the .cer file(s) to this server and check them before importing: certutil -dump C:\Temp\root.cer (thumbprint "Cert Hash(sha1)", "Subject Key Identifier")'
                    Write-Host '  3. In PowerShell as administrator: certutil -addstore Root C:\Temp\root.cer   (intermediate authority: certutil -addstore CA C:\Temp\intermediate.cer)'
                    Write-Host '  4. Run this script again (the enrollment code was not used).' }
                'nom' { Write-Host 'Cause: the certificate does not cover the address of the platform. Use the DNS name of the certificate in VigieAD (Settings > Site address) and generate the script again, or reissue the certificate (HTTPS certificate menu).' }
                'date' { Write-Host 'Cause: the certificate is expired or not yet valid. Renew it on the platform (HTTPS certificate menu) and check the date and time of this server.' }
                default { Write-Host 'Check that the certificate of the platform is issued by a CA trusted by this server, for this exact DNS name, and still valid.' }
            }
        }
        elseif ($web) {
            Write-Host 'Check the DNS name, the firewall (TCP 443 to the platform) and the certificate: it must be issued by a CA trusted by this server (domain PKI) for this exact DNS name.'
            if ($web.Status -eq 'SecureChannelFailure' -and $versionOs.Major -eq 6 -and $versionOs.Minor -le 1) {
                Write-Host 'Windows Server 2008 R2 only knows older TLS 1.2 cipher suites (for example TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 or TLS_RSA_WITH_AES_256_GCM_SHA384): the IIS server of the platform must still accept one of them.' -ForegroundColor Yellow }
        }
        else { Write-Host 'This is not a network error: send this message to your VigieAD administrator.' }
        return }
Write-Host "Platform reachable: $Url"

Step 'Agent files'
foreach ($t in @($NomTache) + $AnciennesTaches) { Remove-Tache $t }
# Previous installation in this folder: removed (the agent enrolls again), so that no older explicit right is left on its files.
if (Test-Path $Dossier) { Remove-Item $Dossier -Recurse -Force }
New-Item -ItemType Directory -Path $Dossier -Force | Out-Null
# The task runs as SYSTEM: the folder and its parent are locked to administrators and SYSTEM only (nobody else may change what SYSTEM runs).
$parentAgent = Split-Path $Dossier -Parent
& icacls.exe $parentAgent /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
& icacls.exe $Dossier /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
# Check: no other account may write in Program Files, the parent folder or the agent folder.
$sures = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0'
foreach ($chemin in $ProgrammesDir, $parentAgent, $Dossier) {
    foreach ($r in (Get-Acl $chemin).Access) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        $sidRegle = $r.IdentityReference.Value
        try { $sidRegle = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
        if ($sures -contains $sidRegle) { continue }
        # Specific write rights, or generic ones (GENERIC_ALL 0x10000000, GENERIC_WRITE 0x40000000) found on inherit-only entries.
        $droitsRegle = [int64]$r.FileSystemRights
        if (($droitsRegle -band [int64]([Security.AccessControl.FileSystemRights]'Write, Delete, ChangePermissions, TakeOwnership, DeleteSubdirectoriesAndFiles')) -or ($droitsRegle -band 0x50000000)) {
            throw "$($r.IdentityReference) can modify $chemin : the agent would run its files as SYSTEM. Remove that right, then run this script again." }
    }
}
# Previous versions installed under ProgramData (key included): removed, with their parent folder when empty.
foreach ($ancien in $AnciensDossiers) {
    if (Test-Path $ancien) { Remove-Item $ancien -Recurse -Force; Write-Host "Previous agent folder removed: $ancien" }
    $parent = Split-Path $ancien -Parent
    if ((Test-Path $parent) -and -not (Get-ChildItem $parent -Force)) { Remove-Item $parent -Force }
}
Copy-Item -LiteralPath $Dll -Destination (Join-Path $Dossier 'AuditAgent.dll') -Force
Step 'Enrolling with the platform'
$corps = '{"serveur":' + [AuditAgent.Outils]::Json($IdServeur) + ',"code":' + [AuditAgent.Outils]::Json($Code) + ',"machine":' + [AuditAgent.Outils]::Json($env:COMPUTERNAME) + '}'
try { $rep = [AuditAgent.Outils]::Requete("$Url/api/agent/inscription", 'POST', $corps, $null) | ConvertFrom-Json }
catch { Write-Host "Enrollment refused: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host 'The code may be expired or already used: generate a new script from the platform.'; return }
Write-Host 'Enrollment accepted.'

[AuditAgent.Outils]::EcrireCle((Join-Path $Dossier 'key.bin'), $rep.cle)
$config = [ordered]@{ Url = $Url; Server = $IdServeur }
Set-Content -Path (Join-Path $Dossier 'config.json') -Value ($config | ConvertTo-Json) -Encoding UTF8
$agent = @'
__AGENT__
'@
Set-Content -Path (Join-Path $Dossier 'Agent.ps1') -Value $agent -Encoding UTF8
# Log and markers of the agent (same rights as its folder: administrators and SYSTEM only).
$etat = Join-Path $Dossier 'State'
New-Item -ItemType Directory -Path $etat -Force | Out-Null
$journal = Join-Path $etat 'last-run.txt'
Set-Content -Path $journal -Value 'Not run yet.' -Encoding UTF8

Step 'Scheduled task'
# Full path: the task never depends on the PATH of the machine.
$powershellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$argumentsTache = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Dossier\Agent.ps1`""
if (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue) {
$action = New-ScheduledTaskAction -Execute $powershellExe -Argument $argumentsTache
# Polls every 5 minutes (outbound HTTPS only); the platform decides when to scan.
$quand = New-ScheduledTaskTrigger -Daily -At '00:00'
$quand.Repetition = (New-ScheduledTaskTrigger -Once -At '00:00' -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 1)).Repetition
$options = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 9) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $NomTache -Action $action -Trigger $quand -Settings $options -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force | Out-Null
} else {
    # Same task through the COM API (Windows Server 2008 R2).
    $planif = Get-Planificateur
    $def = $planif.NewTask(0)
    $def.RegistrationInfo.Description = 'VigieAD: file server agent (polls the platform every 5 minutes).'
    $def.Settings.Compatibility = 2            # Task Scheduler 2.0 (Windows Server 2008 and later)
    $def.Settings.StartWhenAvailable = $true
    $def.Settings.ExecutionTimeLimit = 'PT9H'
    $def.Settings.MultipleInstances = 2        # IgnoreNew
    $def.Settings.DisallowStartIfOnBatteries = $false
    $def.Settings.StopIfGoingOnBatteries = $false
    $def.Principal.LogonType = 5               # service account (SYSTEM)
    $def.Principal.RunLevel = 1                # highest
    $declencheur = $def.Triggers.Create(2)     # daily
    $declencheur.StartBoundary = (Get-Date).Date.ToString('yyyy-MM-dd') + 'T00:00:00'
    $declencheur.DaysInterval = 1
    $declencheur.Repetition.Interval = 'PT5M'
    $declencheur.Repetition.Duration = 'P1D'
    $actionCom = $def.Actions.Create(0)        # program
    $actionCom.Path = $powershellExe
    $actionCom.Arguments = $argumentsTache
    $null = $planif.GetFolder('\').RegisterTaskDefinition($NomTache, $def, 6, 'SYSTEM', $null, 5)
}
Write-Host "Task '$NomTache': every 5 minutes, as SYSTEM (no account created, no local right changed). The daily scan and refreshes are decided by the platform."
$null = (Get-Planificateur).GetFolder('\').GetTask($NomTache).Run($null)
Write-Host "`nAgent installed. The first scan starts within a minute: the result will appear in the platform (File servers) when the scan ends." -ForegroundColor Green
Write-Host "Local log: $journal"
} finally { Remove-Item -LiteralPath $tmpDll -Recurse -Force -ErrorAction SilentlyContinue }
}
