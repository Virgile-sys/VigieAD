<#
.SYNOPSIS
    Installe (ou met a jour) la plateforme d'audit dans IIS.

.DESCRIPTION
    A lancer en administrateur. Organisation du dossier d'installation (ex. C:\AuditPlateforme) :
        Livraison\   nouvelles versions deposees (Site\ + ce script)
        Site\        application publiee dans IIS (copiee depuis Livraison\Site)
        Donnees\     base LiteDB et cles de chiffrement (jamais ecrase)
    Le script peut etre lance depuis le dossier d'installation ou depuis Livraison. Il :
      0. copie la nouvelle version Livraison\Site vers Site (mise a jour sans toucher aux donnees) ;
      1. verifie les prerequis (IIS, module ASP.NET Core / Hosting Bundle .NET 10) ;
      2. restreint les droits NTFS du dossier d'installation (les donnees contiennent des secrets) ;
      3. cree le pool d'applications dedie (identite virtuelle, sans code manage) ;
      4. cree le site HTTPS, avec un certificat auto-signe si aucun n'est fourni ;
      5. demarre le site et affiche l'adresse a ouvrir.

    Relancer le script est sans risque : il met a jour ce qui existe deja.

.PARAMETER NomSite
    Nom du site et du pool IIS. Defaut : AuditPlateforme.

.PARAMETER Port
    Port HTTPS. Defaut : 443.

.PARAMETER NomHote
    Obsolete, ignore : l'adresse du site se regle apres l'installation, dans le site
    (menu Parametres). Le site repond sur toutes les adresses du serveur.

.PARAMETER EmpreinteCertificat
    Empreinte d'un certificat deja present dans LocalMachine\My (recommande en production).
    Si vide : le certificat deja lie au site est conserve s'il est valide (cas d'une mise a jour,
    ou d'un certificat obtenu par le menu Certificat HTTPS), sinon un certificat auto-signe est cree.

.PARAMETER ApprouverCertificatAutoSigne
    Ajoute le certificat auto-signe aux autorites racines de CETTE machine, pour eviter
    l'avertissement du navigateur lors des tests locaux. A ne pas utiliser en production.

.EXAMPLE
    .\Installer-Plateforme.ps1 -ApprouverCertificatAutoSigne
    .\Installer-Plateforme.ps1 -EmpreinteCertificat 0123ABCD...
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9_-]{1,64}$')][string]$NomSite = 'AuditPlateforme',
    [ValidateRange(1, 65535)][int]$Port = 443,
    [ValidatePattern('^$|^[A-Za-z0-9.-]{1,253}$')][string]$NomHote = '',
    [ValidatePattern('^$|^[A-Fa-f0-9]{40}$')][string]$EmpreinteCertificat = '',
    [switch]$ApprouverCertificatAutoSigne
)

$ErrorActionPreference = 'Stop'
if ($NomHote) { Write-Host "-NomHote est ignore : l'adresse du site se regle dans le site (menu Parametres)." -ForegroundColor Yellow }
$Racine  = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if ((Split-Path -Leaf $Racine) -eq 'Livraison') { $Racine = Split-Path -Parent $Racine }
$Site      = Join-Path $Racine 'Site'
$Donnees   = Join-Path $Racine 'Donnees'
$Livraison = Join-Path $Racine 'Livraison'

function Etape([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }

# ---------------------------------------------------------------- 0. Nouvelle version
if (Test-Path (Join-Path $Livraison 'Site\AuditPlateforme.Web.dll')) {
    Etape 'Copie de la version livree'
    New-Item -ItemType Directory -Path $Site -Force | Out-Null
    # app_offline.htm : IIS arrete proprement l'application et libere les fichiers
    $horsLigne = Join-Path $Site 'app_offline.htm'
    Set-Content -Path $horsLigne -Value '<html><body>Mise a jour en cours...</body></html>' -Encoding ASCII
    Start-Sleep -Seconds 3
    & robocopy.exe (Join-Path $Livraison 'Site') $Site /MIR /XF app_offline.htm /R:3 /W:2 /NJH /NJS /NFL /NDL | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "La copie de la nouvelle version a echoue (robocopy $LASTEXITCODE)." }
    Remove-Item $horsLigne -Force
    Write-Host "Version copiee dans $Site"
}

# ---------------------------------------------------------------- 1. Prerequis
Etape 'Verification des prerequis'
if (-not (Test-Path (Join-Path $Site 'AuditPlateforme.Web.dll'))) {
    throw "Fichiers du site introuvables dans $Site (ni dans Livraison\Site)."
}
# IIS absent : active automatiquement le role (serveur) ou la fonctionnalite (poste client).
if (-not (Get-Module -ListAvailable -Name WebAdministration)) {
    Write-Host "IIS n'est pas installe : activation automatique (quelques minutes)..." -ForegroundColor Yellow
    $redemarrage = $false
    if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {
        # Windows Server
        $r = Install-WindowsFeature -Name Web-Server, Web-Default-Doc, Web-Static-Content, Web-Http-Errors, Web-Http-Logging, Web-Filtering, Web-Stat-Compression, Web-Mgmt-Console, Web-Scripting-Tools, Web-AppInit
        if (-not $r.Success) { throw "Activation d'IIS impossible (Install-WindowsFeature). Installez le role Serveur Web (IIS) puis relancez ce script." }
        $redemarrage = ($r.RestartNeeded -eq 'Yes')
    }
    else {
        # Windows 10 / 11 (poste client)
        $fonctions = 'IIS-WebServerRole', 'IIS-WebServer', 'IIS-CommonHttpFeatures', 'IIS-DefaultDocument', 'IIS-StaticContent', 'IIS-HttpErrors',
            'IIS-HealthAndDiagnostics', 'IIS-HttpLogging', 'IIS-Security', 'IIS-RequestFiltering', 'IIS-Performance', 'IIS-HttpCompressionStatic',
            'IIS-WebServerManagementTools', 'IIS-ManagementConsole', 'IIS-ManagementScriptingTools', 'IIS-ApplicationInit'
        foreach ($f in $fonctions) {
            $r = Enable-WindowsOptionalFeature -Online -FeatureName $f -All -NoRestart
            if ($r.RestartNeeded) { $redemarrage = $true }
        }
    }
    if ($redemarrage) {
        Write-Host "IIS est installe mais Windows demande un redemarrage. Redemarrez, puis relancez ce script." -ForegroundColor Yellow
        exit 1
    }
    if (-not (Get-Module -ListAvailable -Name WebAdministration)) {
        throw "IIS a ete active mais son module PowerShell n'est pas encore visible : ouvrez une nouvelle console PowerShell en administrateur et relancez ce script."
    }
    Write-Host 'IIS active.' -ForegroundColor Green
}
Import-Module WebAdministration

# Module IIS ASP.NET Core V2 : declare dans les modules globaux d'IIS par le Hosting Bundle
# (fichier sous %ProgramFiles%\IIS\Asp.Net Core Module\V2, pas dans inetsrv).
$moduleAncm = Get-WebGlobalModule -Name 'AspNetCoreModuleV2' -ErrorAction SilentlyContinue
$ancmOk = [bool]$moduleAncm -and (Test-Path ([Environment]::ExpandEnvironmentVariables($moduleAncm.Image)))
# Lecture directe du dossier du runtime : 'dotnet' n'est pas dans le PATH d'une console ouverte avant l'installation.
$runtimes = @(Get-ChildItem (Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.AspNetCore.App') -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like '10.*' })
$runtimeOk = $runtimes.Count -gt 0
if (-not $runtimeOk) {
    try { $runtimeOk = [bool]((& (Join-Path $env:ProgramFiles 'dotnet\dotnet.exe') --list-runtimes 2>$null) -match '^Microsoft\.AspNetCore\.App 10\.') } catch { }
}
if (-not $ancmOk -or -not $runtimeOk) {
    Write-Host "Le 'ASP.NET Core Hosting Bundle' .NET 10 est requis." -ForegroundColor Yellow
    Write-Host ("  Module IIS AspNetCoreModuleV2 : " + $(if ($ancmOk) { 'present' } else { 'ABSENT (installez ou reparez le Hosting Bundle APRES IIS)' }))
    Write-Host ("  Runtime ASP.NET Core 10       : " + $(if ($runtimeOk) { 'present' } else { 'ABSENT (seule une autre version est peut-etre installee)' }))
    Write-Host "Telechargez-le sur https://dotnet.microsoft.com/download/dotnet/10.0 (section ASP.NET Core Runtime > Windows > Hosting Bundle)."
    Write-Host "Important : il doit etre installe APRES IIS (sinon le module IIS manque : relancez son installation en mode Reparer)."
    Write-Host "Installez-le, lancez 'iisreset' puis relancez ce script : il reprendra ou il s'est arrete."
    exit 1
}
Write-Host 'IIS et ASP.NET Core 10 : OK'

# ---------------------------------------------------------------- 2. Droits NTFS
Etape 'Droits sur le dossier d''installation'
New-Item -ItemType Directory -Path $Donnees -Force | Out-Null
$identitePool = "IIS AppPool\$NomSite"

# Le pool doit exister pour que son identite virtuelle soit reconnue par icacls.
if (-not (Test-Path "IIS:\AppPools\$NomSite")) { New-WebAppPool -Name $NomSite | Out-Null }

# Racine : heritage coupe, seuls Administrateurs et SYSTEM ont le controle total ;
# le pool peut lire le site et modifier uniquement le dossier Donnees.
& icacls.exe $Racine /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "${identitePool}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls a echoue sur $Racine" }
& icacls.exe $Donnees /grant "${identitePool}:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls a echoue sur $Donnees" }

# Livraison : l'utilisateur qui lance l'installation peut y deposer les nouvelles versions
# sans elevation (il ne peut ni lire Donnees ni modifier Site).
New-Item -ItemType Directory -Path $Livraison -Force | Out-Null
$sidUtilisateur = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $Racine /grant "*${sidUtilisateur}:(RX)" | Out-Null
& icacls.exe $Livraison /grant "*${sidUtilisateur}:(OI)(CI)M" | Out-Null
# Outils : scripts lances par SYSTEM (renouvellement du certificat). Le pool peut seulement lire.
$Outils = Join-Path $Racine 'Outils'
New-Item -ItemType Directory -Path $Outils -Force | Out-Null
& icacls.exe $Outils /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "${identitePool}:(OI)(CI)R" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls a echoue sur $Outils" }
Write-Host "Administrateurs, SYSTEM : controle total. $identitePool : lecture (Site, Outils), modification (Donnees)."
Write-Host "$env:USERDOMAIN\$env:USERNAME : depot des nouvelles versions dans Livraison."

# ---------------------------------------------------------------- 3. Pool d'applications
Etape 'Pool d''applications'
$pool = "IIS:\AppPools\$NomSite"
Set-ItemProperty $pool -Name managedRuntimeVersion -Value ''            # Sans code manage (ASP.NET Core)
Set-ItemProperty $pool -Name processModel.identityType -Value 'ApplicationPoolIdentity'
Set-ItemProperty $pool -Name processModel.loadUserProfile -Value $true
Set-ItemProperty $pool -Name startMode -Value 'AlwaysRunning'
# Le moteur d'audit tourne dans le site : pas d'arret sur inactivite ni de recyclage periodique.
Set-ItemProperty $pool -Name processModel.idleTimeout -Value ([TimeSpan]::Zero)
Set-ItemProperty $pool -Name recycling.periodicRestart.time -Value ([TimeSpan]::Zero)
Write-Host "Pool '$NomSite' : identite virtuelle, sans code manage, toujours actif."

# ---------------------------------------------------------------- 4. Certificat et site
Etape 'Certificat HTTPS'
if ($EmpreinteCertificat) {
    $cert = Get-Item "Cert:\LocalMachine\My\$EmpreinteCertificat" -ErrorAction SilentlyContinue
    if (-not $cert) { throw "Certificat $EmpreinteCertificat introuvable dans LocalMachine\My." }
}
else {
    # Mise a jour : on garde le certificat deja lie au site s'il est encore valide.
    $cert = $null
    if (Test-Path "IIS:\Sites\$NomSite") {
        $hash = (Get-WebBinding -Name $NomSite -Protocol https | Select-Object -First 1).certificateHash
        if ($hash) {
            $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $hash -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(7) } | Select-Object -First 1
        }
    }
    if ($cert -and $cert.Subject -ne $cert.Issuer) {
        Write-Host "Certificat actuel conserve : $($cert.Subject), emis par $($cert.Issuer), valable jusqu'au $($cert.NotAfter.ToString('dd/MM/yyyy'))."
    }
    else {
    $noms = @('localhost', $env:COMPUTERNAME)
    try { $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName; if ($fqdn -and $noms -notcontains $fqdn) { $noms = @($fqdn) + $noms } } catch { }
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.FriendlyName -eq "AuditPlateforme ($NomSite)" -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
        Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -DnsName $noms -CertStoreLocation Cert:\LocalMachine\My `
            -FriendlyName "AuditPlateforme ($NomSite)" -NotAfter (Get-Date).AddYears(2) `
            -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable
        Write-Host "Certificat auto-signe cree pour : $($noms -join ', ')"
    }
    if ($ApprouverCertificatAutoSigne) {
        $racineCA = Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $cert.Thumbprint
        if (-not $racineCA) {
            $tmp = Join-Path $env:TEMP "AuditPlateforme.cer"
            Export-Certificate -Cert $cert -FilePath $tmp | Out-Null
            Import-Certificate -FilePath $tmp -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
            Remove-Item $tmp -Force
            Write-Host 'Certificat approuve sur cette machine (tests uniquement).'
        }
    }
    else {
        Write-Host 'Certificat auto-signe : le navigateur affichera un avertissement. Une fois connecte, menu Certificat HTTPS pour obtenir un certificat de votre PKI.' -ForegroundColor Yellow
    }
    }
}

Etape 'Site IIS'
$conflit = Get-WebBinding -Protocol https | Where-Object {
    $_.bindingInformation -match ":${Port}:$" -and $_.ItemXPath -notmatch "@name='$NomSite'" }
if ($conflit) {
    throw "Le port $Port est deja utilise en HTTPS par un autre site. Relancez avec -Port 8443 (par exemple)."
}

if (-not (Test-Path "IIS:\Sites\$NomSite")) {
    New-Website -Name $NomSite -PhysicalPath $Site -ApplicationPool $NomSite -Port $Port -Ssl | Out-Null
}
else {
    Set-ItemProperty "IIS:\Sites\$NomSite" -Name physicalPath -Value $Site
    Set-ItemProperty "IIS:\Sites\$NomSite" -Name applicationPool -Value $NomSite
}
# Une seule liaison HTTPS, sans nom d'hote : l'adresse se regle dans le site (menu Parametres).
$attendue = "*:${Port}:"
$liaisons = @(Get-WebBinding -Name $NomSite -Protocol https)
if ($liaisons.Count -ne 1 -or $liaisons[0].bindingInformation -ne $attendue) {
    foreach ($l in $liaisons) { try { $l.RemoveSslCertificate() } catch { }; Remove-WebBinding -Name $NomSite -BindingInformation $l.bindingInformation -Protocol https }
    New-WebBinding -Name $NomSite -Protocol https -IPAddress '*' -Port $Port -SslFlags 0
}
# Aucun acces en HTTP clair
Get-WebBinding -Name $NomSite -Protocol http | ForEach-Object { Remove-WebBinding -Name $NomSite -BindingInformation $_.bindingInformation -Protocol http }

$liaison = Get-WebBinding -Name $NomSite -Protocol https | Select-Object -First 1
if ($liaison.certificateHash -ne $cert.Thumbprint) {
    try { $liaison.RemoveSslCertificate() } catch { }
    $liaison.AddSslCertificate($cert.Thumbprint, 'My')
}

# Demarrage automatique du site (moteur d'audit) apres un redemarrage d'IIS ou du serveur.
try {
    if ((Get-WindowsOptionalFeature -Online -FeatureName IIS-ApplicationInit).State -ne 'Enabled') {
        Enable-WindowsOptionalFeature -Online -FeatureName IIS-ApplicationInit -All -NoRestart | Out-Null
    }
    Set-ItemProperty "IIS:\Sites\$NomSite" -Name applicationDefaults.preloadEnabled -Value $true
    Write-Host 'Prechargement du site : active.'
}
catch { Write-Host "Prechargement non active ($($_.Exception.Message)) : l'audit planifie demarrera a la premiere visite du site." -ForegroundColor Yellow }
Write-Host "Liaison HTTPS : $($liaison.bindingInformation), certificat $($cert.Thumbprint)"

# ---------------------------------------------------------------- 5. Demarrage
Etape 'Demarrage'
Restart-WebAppPool -Name $NomSite -ErrorAction SilentlyContinue
Start-Website -Name $NomSite -ErrorAction SilentlyContinue
$url = if ($Port -eq 443) { "https://localhost/" } else { "https://localhost:$Port/" }
Write-Host "`nPlateforme installee. Ouvrez sur CE serveur : $url" -ForegroundColor Green
Write-Host 'Au premier lancement, definissez le mot de passe du compte Admin de secours (utilisable depuis ce serveur uniquement).'
