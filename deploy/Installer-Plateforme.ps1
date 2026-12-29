<#
.SYNOPSIS
    Installs (or updates) VigieAD in IIS.

.DESCRIPTION
    Run as administrator. Layout of the installation folder (e.g. C:\AuditPlateforme):
        Livraison\   new versions dropped here (Site\ + this script)
        Site\        application published in IIS (copied from Livraison\Site)
        Donnees\     LiteDB database and encryption keys (never overwritten)
    The script can be run from the installation folder or from Livraison. It:
      0. copies the new version from Livraison\Site to Site (update without touching the data);
      1. checks the prerequisites (IIS, ASP.NET Core module / .NET 10 Hosting Bundle);
      2. restricts NTFS permissions on the installation folder (the data contains secrets);
      3. creates the dedicated application pool (virtual identity, no managed code);
      4. creates the HTTPS site, with a self-signed certificate if none is provided;
      5. starts the site and shows the address to open.

    Running the script again is safe: it updates what already exists.

.PARAMETER SiteName
    IIS site and pool name. Default: AuditPlateforme.

.PARAMETER Port
    HTTPS port. Default: 443.

.PARAMETER HostName
    Obsolete, ignored: the site address is set after installation, in the site
    (Settings menu). The site answers on every address of the server.

.PARAMETER CertificateThumbprint
    Thumbprint of a certificate already in LocalMachine\My (recommended in production).
    If empty: the certificate already bound to the site is kept if still valid (update,
    or certificate obtained from the HTTPS certificate menu), otherwise a self-signed certificate is created.

.PARAMETER TrustSelfSignedCertificate
    Adds the self-signed certificate to the trusted root authorities of THIS machine, to avoid
    the browser warning during local tests. Do not use in production.

.EXAMPLE
    .\Installer-Plateforme.ps1 -TrustSelfSignedCertificate
    .\Installer-Plateforme.ps1 -CertificateThumbprint 0123ABCD...
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Alias('NomSite')][ValidatePattern('^[A-Za-z0-9_-]{1,64}$')][string]$SiteName = 'AuditPlateforme',
    [ValidateRange(1, 65535)][int]$Port = 443,
    [Alias('NomHote')][ValidatePattern('^$|^[A-Za-z0-9.-]{1,253}$')][string]$HostName = '',
    [Alias('EmpreinteCertificat')][ValidatePattern('^$|^[A-Fa-f0-9]{40}$')][string]$CertificateThumbprint = '',
    [Alias('ApprouverCertificatAutoSigne')][switch]$TrustSelfSignedCertificate
)

$ErrorActionPreference = 'Stop'
if ($HostName) { Write-Host "-HostName is ignored: the site address is set in the site (Settings menu)." -ForegroundColor Yellow }
$Root      = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if ((Split-Path -Leaf $Root) -eq 'Livraison') { $Root = Split-Path -Parent $Root }
$SiteDir   = Join-Path $Root 'Site'
$DataDir   = Join-Path $Root 'Donnees'
$DropDir   = Join-Path $Root 'Livraison'

function Step([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }

# ---------------------------------------------------------------- 0. New version
if (Test-Path (Join-Path $DropDir 'Site\AuditPlateforme.Web.dll')) {
    Step 'Copying the delivered version'
    New-Item -ItemType Directory -Path $SiteDir -Force | Out-Null
    # app_offline.htm: IIS stops the application cleanly and releases the files
    $offline = Join-Path $SiteDir 'app_offline.htm'
    Set-Content -Path $offline -Value '<html><body>Update in progress...</body></html>' -Encoding ASCII
    Start-Sleep -Seconds 3
    & robocopy.exe (Join-Path $DropDir 'Site') $SiteDir /MIR /XF app_offline.htm /R:3 /W:2 /NJH /NJS /NFL /NDL | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copying the new version failed (robocopy $LASTEXITCODE)." }
    Remove-Item $offline -Force
    Write-Host "Version copied to $SiteDir"
}

# ---------------------------------------------------------------- 1. Prerequisites
Step 'Checking prerequisites'
if (-not (Test-Path (Join-Path $SiteDir 'AuditPlateforme.Web.dll'))) {
    throw "Site files not found in $SiteDir (nor in Livraison\Site)."
}
# IIS missing: enable the role (server) or the feature (client) automatically.
if (-not (Get-Module -ListAvailable -Name WebAdministration)) {
    Write-Host "IIS is not installed: enabling it automatically (a few minutes)..." -ForegroundColor Yellow
    $restartNeeded = $false
    if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {
        # Windows Server
        $r = Install-WindowsFeature -Name Web-Server, Web-Default-Doc, Web-Static-Content, Web-Http-Errors, Web-Http-Logging, Web-Filtering, Web-Stat-Compression, Web-Mgmt-Console, Web-Scripting-Tools, Web-AppInit
        if (-not $r.Success) { throw "Could not enable IIS (Install-WindowsFeature). Install the Web Server (IIS) role, then run this script again." }
        $restartNeeded = ($r.RestartNeeded -eq 'Yes')
    }
    else {
        # Windows 10 / 11 (client)
        $features = 'IIS-WebServerRole', 'IIS-WebServer', 'IIS-CommonHttpFeatures', 'IIS-DefaultDocument', 'IIS-StaticContent', 'IIS-HttpErrors',
            'IIS-HealthAndDiagnostics', 'IIS-HttpLogging', 'IIS-Security', 'IIS-RequestFiltering', 'IIS-Performance', 'IIS-HttpCompressionStatic',
            'IIS-WebServerManagementTools', 'IIS-ManagementConsole', 'IIS-ManagementScriptingTools', 'IIS-ApplicationInit'
        foreach ($f in $features) {
            $r = Enable-WindowsOptionalFeature -Online -FeatureName $f -All -NoRestart
            if ($r.RestartNeeded) { $restartNeeded = $true }
        }
    }
    if ($restartNeeded) {
        Write-Host "IIS is installed but Windows requires a restart. Restart, then run this script again." -ForegroundColor Yellow
        exit 1
    }
    if (-not (Get-Module -ListAvailable -Name WebAdministration)) {
        throw "IIS was enabled but its PowerShell module is not visible yet: open a new PowerShell console as administrator and run this script again."
    }
    Write-Host 'IIS enabled.' -ForegroundColor Green
}
Import-Module WebAdministration

# IIS ASP.NET Core Module V2: registered in the IIS global modules by the Hosting Bundle
# (file under %ProgramFiles%\IIS\Asp.Net Core Module\V2, not in inetsrv).
$ancmModule = Get-WebGlobalModule -Name 'AspNetCoreModuleV2' -ErrorAction SilentlyContinue
$ancmOk = [bool]$ancmModule -and (Test-Path ([Environment]::ExpandEnvironmentVariables($ancmModule.Image)))
# Read the runtime folder directly: 'dotnet' is not in the PATH of a console opened before the installation.
# Minimum version: security fixes of .NET 10.0.16 (older 10.x runtimes are refused).
$minRuntime = [version]'10.0.16'
$runtimes = @(Get-ChildItem (Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.AspNetCore.App') -Directory -ErrorAction SilentlyContinue |
    ForEach-Object { $v = $null; if ([version]::TryParse(($_.Name -replace '-.*$', ''), [ref]$v)) { $v } } | Where-Object { $_.Major -eq 10 })
if ($runtimes.Count -eq 0) {
    try {
        $runtimes = @((& (Join-Path $env:ProgramFiles 'dotnet\dotnet.exe') --list-runtimes 2>$null) | ForEach-Object {
            if ($_ -match '^Microsoft\.AspNetCore\.App (10\.\d+\.\d+)') { [version]$Matches[1] } })
    } catch { }
}
$bestRuntime = $runtimes | Sort-Object -Descending | Select-Object -First 1
$runtimeOk = $null -ne $bestRuntime -and $bestRuntime -ge $minRuntime
if (-not $ancmOk -or -not $runtimeOk) {
    Write-Host "The .NET 10 'ASP.NET Core Hosting Bundle' $minRuntime or later is required." -ForegroundColor Yellow
    Write-Host ("  IIS module AspNetCoreModuleV2 : " + $(if ($ancmOk) { 'present' } else { 'MISSING (install or repair the Hosting Bundle AFTER IIS)' }))
    Write-Host ("  ASP.NET Core runtime found    : " + $(if ($bestRuntime) { "$bestRuntime" } else { 'none (maybe only another major version is installed)' }))
    Write-Host ("  ASP.NET Core runtime expected : $minRuntime or later" + $(if ($bestRuntime -and -not $runtimeOk) { ' (security update required)' } else { '' }))
    Write-Host "Download the latest Hosting Bundle from https://dotnet.microsoft.com/download/dotnet/10.0 (ASP.NET Core Runtime > Windows > Hosting Bundle)."
    Write-Host "Important: it must be installed AFTER IIS (otherwise the IIS module is missing: run its installer again in Repair mode)."
    Write-Host "Install it, run 'iisreset', then run this script again: it resumes where it stopped."
    exit 1
}
Write-Host "IIS and ASP.NET Core $bestRuntime : OK"

# ---------------------------------------------------------------- 2. NTFS permissions
Step 'Permissions on the installation folder'
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
$poolIdentity = "IIS AppPool\$SiteName"

# The pool must exist so that icacls recognizes its virtual identity.
if (-not (Test-Path "IIS:\AppPools\$SiteName")) { New-WebAppPool -Name $SiteName | Out-Null }

# Root: inheritance removed, only Administrators and SYSTEM have full control;
# the pool can read the site and modify only the Donnees folder.
& icacls.exe $Root /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "${poolIdentity}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $Root" }
& icacls.exe $DataDir /grant "${poolIdentity}:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $DataDir" }

# Livraison: the user running the installation can drop new versions there
# without elevation (they can neither read Donnees nor modify Site).
New-Item -ItemType Directory -Path $DropDir -Force | Out-Null
$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $Root /grant "*${userSid}:(RX)" | Out-Null
& icacls.exe $DropDir /grant "*${userSid}:(OI)(CI)M" | Out-Null
# Outils: scripts run by SYSTEM (certificate renewal). The pool can only read.
$ToolsDir = Join-Path $Root 'Outils'
New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null
& icacls.exe $ToolsDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "${poolIdentity}:(OI)(CI)R" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $ToolsDir" }
Write-Host "Administrators, SYSTEM: full control. ${poolIdentity}: read (Site, Outils), modify (Donnees)."
Write-Host "$env:USERDOMAIN\$env:USERNAME : can drop new versions in Livraison."

# ---------------------------------------------------------------- 3. Application pool
Step 'Application pool'
$pool = "IIS:\AppPools\$SiteName"
Set-ItemProperty $pool -Name managedRuntimeVersion -Value ''            # No managed code (ASP.NET Core)
Set-ItemProperty $pool -Name processModel.identityType -Value 'ApplicationPoolIdentity'
Set-ItemProperty $pool -Name processModel.loadUserProfile -Value $true
Set-ItemProperty $pool -Name startMode -Value 'AlwaysRunning'
# The audit engine runs inside the site: no idle shutdown and no periodic recycling.
Set-ItemProperty $pool -Name processModel.idleTimeout -Value ([TimeSpan]::Zero)
Set-ItemProperty $pool -Name recycling.periodicRestart.time -Value ([TimeSpan]::Zero)
Write-Host "Pool '$SiteName': virtual identity, no managed code, always running."

# ---------------------------------------------------------------- 4. Certificate and site
Step 'HTTPS certificate'
if ($CertificateThumbprint) {
    $cert = Get-Item "Cert:\LocalMachine\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
    if (-not $cert) { throw "Certificate $CertificateThumbprint not found in LocalMachine\My." }
}
else {
    # Update: keep the certificate already bound to the site if it is still valid.
    $cert = $null
    if (Test-Path "IIS:\Sites\$SiteName") {
        $hash = (Get-WebBinding -Name $SiteName -Protocol https | Select-Object -First 1).certificateHash
        if ($hash) {
            $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $hash -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(7) } | Select-Object -First 1
        }
    }
    if ($cert -and $cert.Subject -ne $cert.Issuer) {
        Write-Host "Current certificate kept: $($cert.Subject), issued by $($cert.Issuer), valid until $($cert.NotAfter.ToString('yyyy-MM-dd'))."
    }
    else {
    $names = @('localhost', $env:COMPUTERNAME)
    try { $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName; if ($fqdn -and $names -notcontains $fqdn) { $names = @($fqdn) + $names } } catch { }
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.FriendlyName -eq "AuditPlateforme ($SiteName)" -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
        Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -DnsName $names -CertStoreLocation Cert:\LocalMachine\My `
            -FriendlyName "AuditPlateforme ($SiteName)" -NotAfter (Get-Date).AddYears(2) `
            -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable
        Write-Host "Self-signed certificate created for: $($names -join ', ')"
    }
    if ($TrustSelfSignedCertificate) {
        $rootCa = Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $cert.Thumbprint
        if (-not $rootCa) {
            $tmp = Join-Path $env:TEMP "AuditPlateforme.cer"
            Export-Certificate -Cert $cert -FilePath $tmp | Out-Null
            Import-Certificate -FilePath $tmp -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
            Remove-Item $tmp -Force
            Write-Host 'Certificate trusted on this machine (tests only).'
        }
    }
    else {
        Write-Host 'Self-signed certificate: the browser will show a warning. Once signed in, use the HTTPS certificate menu to get a certificate from your PKI.' -ForegroundColor Yellow
    }
    }
}

Step 'IIS site'
$conflict = Get-WebBinding -Protocol https | Where-Object {
    $_.bindingInformation -match ":${Port}:$" -and $_.ItemXPath -notmatch "@name='$SiteName'" }
if ($conflict) {
    throw "Port $Port is already used for HTTPS by another site. Run again with -Port 8443 (for example)."
}

if (-not (Test-Path "IIS:\Sites\$SiteName")) {
    New-Website -Name $SiteName -PhysicalPath $SiteDir -ApplicationPool $SiteName -Port $Port -Ssl | Out-Null
}
else {
    Set-ItemProperty "IIS:\Sites\$SiteName" -Name physicalPath -Value $SiteDir
    Set-ItemProperty "IIS:\Sites\$SiteName" -Name applicationPool -Value $SiteName
}
# A single HTTPS binding, without host name: the address is set in the site (Settings menu).
$expected = "*:${Port}:"
$bindings = @(Get-WebBinding -Name $SiteName -Protocol https)
if ($bindings.Count -ne 1 -or $bindings[0].bindingInformation -ne $expected) {
    foreach ($l in $bindings) { try { $l.RemoveSslCertificate() } catch { }; Remove-WebBinding -Name $SiteName -BindingInformation $l.bindingInformation -Protocol https }
    New-WebBinding -Name $SiteName -Protocol https -IPAddress '*' -Port $Port -SslFlags 0
}
# No plain HTTP access
Get-WebBinding -Name $SiteName -Protocol http | ForEach-Object { Remove-WebBinding -Name $SiteName -BindingInformation $_.bindingInformation -Protocol http }

$binding = Get-WebBinding -Name $SiteName -Protocol https | Select-Object -First 1
if ($binding.certificateHash -ne $cert.Thumbprint) {
    try { $binding.RemoveSslCertificate() } catch { }
    $binding.AddSslCertificate($cert.Thumbprint, 'My')
}

# Start the site (audit engine) automatically after an IIS or server restart.
try {
    if ((Get-WindowsOptionalFeature -Online -FeatureName IIS-ApplicationInit).State -ne 'Enabled') {
        Enable-WindowsOptionalFeature -Online -FeatureName IIS-ApplicationInit -All -NoRestart | Out-Null
    }
    Set-ItemProperty "IIS:\Sites\$SiteName" -Name applicationDefaults.preloadEnabled -Value $true
    Write-Host 'Site preload: enabled.'
}
catch { Write-Host "Preload not enabled ($($_.Exception.Message)): the scheduled audit will start at the first visit of the site." -ForegroundColor Yellow }
Write-Host "HTTPS binding: $($binding.bindingInformation), certificate $($cert.Thumbprint)"

# ---------------------------------------------------------------- 5. Start
Step 'Starting'
Restart-WebAppPool -Name $SiteName -ErrorAction SilentlyContinue
Start-Website -Name $SiteName -ErrorAction SilentlyContinue
$url = if ($Port -eq 443) { "https://localhost/" } else { "https://localhost:$Port/" }
Write-Host "`nVigieAD installed. Open on THIS server: $url" -ForegroundColor Green
Write-Host 'At first launch, set the password of the emergency Admin account (usable from this server only).'
