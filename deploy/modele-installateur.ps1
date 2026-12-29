<#
.SYNOPSIS
    VigieAD - installation / update, version __VERSION__.

.DESCRIPTION
    This file contains the whole application as text.
      1. Extract the zip, e.g. to C:\Temp\VigieAD-Install (keep the Bibliotheques folder next to this script).
      2. In PowerShell as administrator:
           Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force
           C:\Temp\VigieAD-Install\Installer-VigieAD.ps1 [-CertificateThumbprint ...]

    Security:
      - the platform code is checked by SHA256 hash (detects an incomplete or modified file);
      - third-party libraries are taken from the Bibliotheques folder delivered with the script (or, failing that,
        downloaded from nuget.org) and checked by SHA256 hash before use;
      - no data or configuration is contained here: the Donnees folder is never touched.

.PARAMETER InstallRoot
    Installation folder. Default: C:\VigieAD.
    If the IIS site already runs from another folder (for example C:\AuditPlateforme, earlier versions), the script stops
    without changing anything: move the installation first, or pass -InstallRoot with the current folder.

.PARAMETER NoInstall
    Only prepares Livraison\ without running the IIS installation.

    The other parameters (-CertificateThumbprint, -Port, -SiteName, -TrustSelfSignedCertificate)
    are passed to Installer-Plateforme.ps1.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Alias('Racine')][string]$InstallRoot = 'C:\VigieAD',
    [Alias('SansInstallation')][switch]$NoInstall,
    [Alias('NomSite')][string]$SiteName = 'AuditPlateforme',
    [int]$Port = 443,
    [Alias('NomHote')][string]$HostName = '',
    [Alias('EmpreinteCertificat')][string]$CertificateThumbprint = '',
    [Alias('ApprouverCertificatAutoSigne')][switch]$TrustSelfSignedCertificate
)

$ErrorActionPreference = 'Stop'
$Version = '__VERSION__'
$PackageSha256 = '__SHA__'
$Dependencies = @(
__DEPS__
)

# IIS installation script (written to the installation folder)
$IisInstaller = @'
__INSTALLEUR__
'@

# Platform code (zip archive encoded in base64)
$Package = @'
__PAQUET__
'@

function Step([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }
function Sha256([byte[]]$bytes) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($bytes))).Replace('-', '') } finally { $h.Dispose() }
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$work = Join-Path $env:TEMP ("VigieAD-" + [guid]::NewGuid().ToString('N'))
$siteTemp = Join-Path $work 'Site'
New-Item -ItemType Directory -Path $siteTemp -Force | Out-Null

try {
    Step "VigieAD $Version : checking the package"
    try { $bytes = [Convert]::FromBase64String((($Package -split "`r?`n") -join '').Trim()) } catch { $bytes = [byte[]]@() }
    $computed = Sha256 $bytes
    if ($computed -ne $PackageSha256) {
        throw "Wrong package hash: the file is incomplete or modified. Download the zip again."
    }
    $zip = Join-Path $work 'app.zip'
    [IO.File]::WriteAllBytes($zip, $bytes)
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $siteTemp)
    Write-Host "Package intact ($([math]::Round($bytes.Length / 1KB)) KB)."

    Step 'Third-party libraries (checked by SHA256)'
    # Zip delivery: the libraries are provided next to the script (Bibliotheques folder),
    # otherwise they are downloaded from nuget.org. In both cases the hash is checked.
    $localLibs = Join-Path $(if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }) 'Bibliotheques'
    foreach ($d in $Dependencies) {
        $local = Join-Path $localLibs $d.Destination
        if (Test-Path -LiteralPath $local) {
            if ((Sha256 ([IO.File]::ReadAllBytes($local))) -ne $d.Sha256Dll) { throw "Wrong hash for ${local}: file modified, stopping." }
            $target = Join-Path $siteTemp $d.Destination
            New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
            Copy-Item -LiteralPath $local -Destination $target -Force
            Write-Host ("  OK  {0} {1} (provided)" -f $d.Id, $d.Version)
            continue
        }
        $id = $d.Id.ToLowerInvariant()
        $url = "https://api.nuget.org/v3-flatcontainer/$id/$($d.Version)/$id.$($d.Version).nupkg"
        $nupkg = Join-Path $work "$id.$($d.Version).nupkg"
        Invoke-WebRequest -Uri $url -OutFile $nupkg -UseBasicParsing
        if ((Sha256 ([IO.File]::ReadAllBytes($nupkg))) -ne $d.Sha256Nupkg) { throw "Wrong hash for package $($d.Id) $($d.Version): stopping." }
        $archive = [IO.Compression.ZipFile]::OpenRead($nupkg)
        try {
            $entry = $archive.GetEntry($d.Entree)
            if (-not $entry) { throw "File $($d.Entree) missing from package $($d.Id)." }
            $target = Join-Path $siteTemp $d.Destination
            New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
        } finally { $archive.Dispose() }
        if ((Sha256 ([IO.File]::ReadAllBytes($target))) -ne $d.Sha256Dll) { throw "Wrong hash for $($d.Entree): stopping." }
        Write-Host ("  OK  {0} {1}" -f $d.Id, $d.Version)
    }

    # Never a second installation next to an existing one: the IIS site must already use this folder.
    try { Import-Module WebAdministration -ErrorAction Stop; $sitePath = if (Test-Path "IIS:\Sites\$SiteName") { [Environment]::ExpandEnvironmentVariables((Get-ItemProperty "IIS:\Sites\$SiteName" -Name physicalPath)) } } catch { $sitePath = $null }
    if ($sitePath -and $sitePath.TrimEnd('\') -ne (Join-Path $InstallRoot 'Site').TrimEnd('\')) {
        throw "The IIS site '$SiteName' runs from $sitePath, not from $InstallRoot. Nothing was changed. Point the site to the folder that holds your data (its Donnees folder), or run again with -InstallRoot set to that folder."
    }

    Step 'Copying to Livraison'
    $dropDir = Join-Path $InstallRoot 'Livraison'
    New-Item -ItemType Directory -Path (Join-Path $dropDir 'Site') -Force | Out-Null
    & robocopy.exe $siteTemp (Join-Path $dropDir 'Site') /MIR /R:2 /W:2 /NJH /NJS /NFL /NDL | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Could not copy to $dropDir (robocopy $LASTEXITCODE)." }
    # Note: PowerShell variable names are case-insensitive.
    $iisScriptPath = Join-Path $InstallRoot 'Installer-Plateforme.ps1'
    Set-Content -Path $iisScriptPath -Value $IisInstaller -Encoding ASCII
    Copy-Item $iisScriptPath (Join-Path $dropDir 'Installer-Plateforme.ps1') -Force
    Write-Host "Version $Version ready in $dropDir"
}
finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($NoInstall) { return }

Step 'Installing in IIS'
$params = @{ SiteName = $SiteName; Port = $Port }
if ($HostName) { $params.HostName = $HostName }
if ($CertificateThumbprint) { $params.CertificateThumbprint = $CertificateThumbprint }
if ($TrustSelfSignedCertificate) { $params.TrustSelfSignedCertificate = $true }
& (Join-Path $InstallRoot 'Installer-Plateforme.ps1') @params
