<#
.SYNOPSIS
    Plateforme d'audit - installation / mise a jour version __VERSION__ (paquet texte a coller).

.DESCRIPTION
    Ce fichier contient toute l'application sous forme de texte : pas de transfert de fichier.
      1. Copier tout ce texte, le coller dans le Bloc-notes du serveur.
      2. Enregistrer sous C:\Temp\Installer-AuditPlateforme.ps1 (encodage ANSI ou UTF-8).
      3. Dans PowerShell en administrateur :
           Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force
           C:\Temp\Installer-AuditPlateforme.ps1 [-EmpreinteCertificat ...]

    Securite :
      - le code de la plateforme est verifie par empreinte SHA256 (detecte un collage incomplet ou modifie) ;
      - les bibliotheques tierces sont prises dans le dossier Bibliotheques livre avec le script (ou, a defaut,
        telechargees depuis nuget.org) et verifiees par empreinte SHA256 avant utilisation ;
      - aucune donnee ni configuration n'est contenue ici : le dossier Donnees n'est jamais touche.

.PARAMETER Racine
    Dossier d'installation. Defaut : C:\AuditPlateforme.

.PARAMETER SansInstallation
    Prepare seulement Livraison\ sans lancer l'installation IIS.

    Les autres parametres (-EmpreinteCertificat, -Port, -NomSite, -ApprouverCertificatAutoSigne)
    sont transmis a Installer-Plateforme.ps1.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$Racine = 'C:\AuditPlateforme',
    [switch]$SansInstallation,
    [string]$NomSite = 'AuditPlateforme',
    [int]$Port = 443,
    [string]$NomHote = '',
    [string]$EmpreinteCertificat = '',
    [switch]$ApprouverCertificatAutoSigne
)

$ErrorActionPreference = 'Stop'
$Version = '__VERSION__'
$PaquetSha256 = '__SHA__'
$Dependances = @(
__DEPS__
)

# Script d'installation IIS (ecrit dans le dossier d'installation)
$Installeur = @'
__INSTALLEUR__
'@

# Code de la plateforme (archive zip encodee en base64)
$Paquet = @'
__PAQUET__
'@

function Etape([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }
function Sha256([byte[]]$octets) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($octets))).Replace('-', '') } finally { $h.Dispose() }
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$travail = Join-Path $env:TEMP ("AuditPlateforme-" + [guid]::NewGuid().ToString('N'))
$siteTemp = Join-Path $travail 'Site'
New-Item -ItemType Directory -Path $siteTemp -Force | Out-Null

try {
    Etape "Plateforme d'audit $Version : verification du paquet"
    try { $octets = [Convert]::FromBase64String((($Paquet -split "`r?`n") -join '').Trim()) } catch { $octets = [byte[]]@() }
    $calc = Sha256 $octets
    if ($calc -ne $PaquetSha256) {
        throw "Empreinte du paquet incorrecte : le texte colle est incomplet ou modifie. Recopiez le fichier en entier."
    }
    $zip = Join-Path $travail 'app.zip'
    [IO.File]::WriteAllBytes($zip, $octets)
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $siteTemp)
    Write-Host "Paquet integre ($([math]::Round($octets.Length / 1KB)) Ko)."

    Etape 'Bibliotheques tierces (verifiees par SHA256)'
    # Livraison .zip : les bibliotheques sont fournies a cote du script (dossier Bibliotheques),
    # sinon elles sont telechargees depuis nuget.org. Dans les deux cas l'empreinte est verifiee.
    $locales = Join-Path $(if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }) 'Bibliotheques'
    foreach ($d in $Dependances) {
        $locale = Join-Path $locales $d.Destination
        if (Test-Path -LiteralPath $locale) {
            if ((Sha256 ([IO.File]::ReadAllBytes($locale))) -ne $d.Sha256Dll) { throw "Empreinte incorrecte pour $locale : fichier modifie, arret." }
            $cible = Join-Path $siteTemp $d.Destination
            New-Item -ItemType Directory -Path (Split-Path $cible -Parent) -Force | Out-Null
            Copy-Item -LiteralPath $locale -Destination $cible -Force
            Write-Host ("  OK  {0} {1} (fourni)" -f $d.Id, $d.Version)
            continue
        }
        $id = $d.Id.ToLowerInvariant()
        $url = "https://api.nuget.org/v3-flatcontainer/$id/$($d.Version)/$id.$($d.Version).nupkg"
        $nupkg = Join-Path $travail "$id.$($d.Version).nupkg"
        Invoke-WebRequest -Uri $url -OutFile $nupkg -UseBasicParsing
        if ((Sha256 ([IO.File]::ReadAllBytes($nupkg))) -ne $d.Sha256Nupkg) { throw "Empreinte incorrecte pour le paquet $($d.Id) $($d.Version) : arret." }
        $archive = [IO.Compression.ZipFile]::OpenRead($nupkg)
        try {
            $entree = $archive.GetEntry($d.Entree)
            if (-not $entree) { throw "Fichier $($d.Entree) absent du paquet $($d.Id)." }
            $cible = Join-Path $siteTemp $d.Destination
            New-Item -ItemType Directory -Path (Split-Path $cible -Parent) -Force | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entree, $cible, $true)
        } finally { $archive.Dispose() }
        if ((Sha256 ([IO.File]::ReadAllBytes($cible))) -ne $d.Sha256Dll) { throw "Empreinte incorrecte pour $($d.Entree) : arret." }
        Write-Host ("  OK  {0} {1}" -f $d.Id, $d.Version)
    }

    Etape 'Depot dans Livraison'
    $livraison = Join-Path $Racine 'Livraison'
    New-Item -ItemType Directory -Path (Join-Path $livraison 'Site') -Force | Out-Null
    & robocopy.exe $siteTemp (Join-Path $livraison 'Site') /MIR /R:2 /W:2 /NJH /NJS /NFL /NDL | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copie vers $livraison impossible (robocopy $LASTEXITCODE)." }
    # Attention : PowerShell ne distingue pas les majuscules dans les noms de variables.
    $cheminScriptIIS = Join-Path $Racine 'Installer-Plateforme.ps1'
    Set-Content -Path $cheminScriptIIS -Value $Installeur -Encoding ASCII
    Copy-Item $cheminScriptIIS (Join-Path $livraison 'Installer-Plateforme.ps1') -Force
    Write-Host "Version $Version prete dans $livraison"
}
finally {
    Remove-Item $travail -Recurse -Force -ErrorAction SilentlyContinue
}

if ($SansInstallation) { return }

Etape 'Installation dans IIS'
$params = @{ NomSite = $NomSite; Port = $Port }
if ($NomHote) { $params.NomHote = $NomHote }
if ($EmpreinteCertificat) { $params.EmpreinteCertificat = $EmpreinteCertificat }
if ($ApprouverCertificatAutoSigne) { $params.ApprouverCertificatAutoSigne = $true }
& (Join-Path $Racine 'Installer-Plateforme.ps1') @params
