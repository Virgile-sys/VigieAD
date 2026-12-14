# Plateforme d'audit : agent de scan NTFS local pour le serveur __SERVEUR__.
# Genere le __GENERE__. Contient un code d'inscription a usage unique, valable jusqu'au __EXPIRE__.
# A traiter comme un mot de passe : ne pas l'envoyer par mail, le supprimer apres usage.
# A coller une seule fois dans PowerShell ouvert EN ADMINISTRATEUR sur __SERVEUR__.
& {
$ErrorActionPreference = 'Stop'
$Attendu   = '__SERVEUR__'
$Url       = '__URL__'
$Empreinte = '__EMPREINTE__'
$IdServeur = '__ID__'
$Code      = '__CODE__'
$Heure     = '__HEURE__'
$Racines   = @(__RACINES__)
$Conformes = @(__CONFORMES__)
$NomCompte = 'svc-auditntfs'
$Dossier   = Join-Path $env:ProgramData 'AuditPlateforme\Agent'
$NomTache  = 'AuditPlateforme - Scan NTFS'

function Etape([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Ouvrez PowerShell en tant qu''administrateur puis recollez ce script.' -ForegroundColor Red; return }
$court = $Attendu.Split('.')[0]
if ($env:COMPUTERNAME -ne $court) {
    Write-Host "Ce script est prevu pour le serveur $Attendu, pas pour $env:COMPUTERNAME. Arret." -ForegroundColor Red; return }

$Source = @'
__SOURCE__
'@
Add-Type -TypeDefinition $Source -ReferencedAssemblies System.Security
[AuditAgent.Outils]::Initialiser($Empreinte)

Etape 'Lien avec la plateforme'
try { $r = [AuditAgent.Outils]::Requete("$Url/api/agent/ping", 'GET', $null, $null) }
catch { Write-Host "Plateforme injoignable ($Url) : $($_.Exception.InnerException.Message) $($_.Exception.Message)" -ForegroundColor Red
        Write-Host 'Verifiez le nom DNS, le pare-feu (TCP 443 vers la plateforme) et le certificat.'; return }
Write-Host "Plateforme joignable : $Url"

Etape 'Chemins a analyser'
$locales = foreach ($c in $Racines) {
    if ($c -match '^\\\\([^\\]+)\\([^\\]+)(.*)$' -and ($Matches[1].Split('.')[0] -eq $env:COMPUTERNAME)) {
        $partage = $Matches[2]; $reste = $Matches[3]
        $p = (Get-CimInstance Win32_Share | Where-Object { $_.Name -eq $partage } | Select-Object -First 1).Path
        if (-not $p) { Write-Host "Partage introuvable : $c" -ForegroundColor Red; return }
        $p.TrimEnd('\') + $reste
    } else { $c }
}
foreach ($l in $locales) {
    if (-not (Test-Path -LiteralPath $l)) { Write-Host "Chemin introuvable sur ce serveur : $l" -ForegroundColor Red; return }
    Write-Host "  $l"
}

Etape 'Inscription aupres de la plateforme'
$corps = '{"serveur":' + [AuditAgent.Outils]::Json($IdServeur) + ',"code":' + [AuditAgent.Outils]::Json($Code) + ',"machine":' + [AuditAgent.Outils]::Json($env:COMPUTERNAME) + '}'
try { $rep = [AuditAgent.Outils]::Requete("$Url/api/agent/inscription", 'POST', $corps, $null) | ConvertFrom-Json }
catch { Write-Host "Inscription refusee : $($_.Exception.Message)" -ForegroundColor Red
        Write-Host 'Le code est peut-etre expire ou deja utilise : generez un nouveau script depuis la plateforme.'; return }
Write-Host 'Inscription acceptee.'

Etape "Compte local $NomCompte (hors domaine, non administrateur)"
$octets = New-Object byte[] 48
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($octets)
$mdp = 'Aa1!' + ([Convert]::ToBase64String($octets) -replace '[+/=]', 'x')
$ordi = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
$existant = $null
try { $existant = [ADSI]"WinNT://$env:COMPUTERNAME/$NomCompte,user"; $null = $existant.Name } catch { $existant = $null }
if ($existant -and $existant.Path) { $u = $existant } else { $u = $ordi.Create('User', $NomCompte) }
$u.SetPassword($mdp)
$u.Description = 'Plateforme d''audit : scan NTFS local (lecture seule)'
$u.UserFlags = (([int]$u.UserFlags.Value) -bor 0x10000 -bor 0x40) -band (-bnot 0x2)
$u.SetInfo()
$sid = (New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\$NomCompte")).Translate([Security.Principal.SecurityIdentifier]).Value
Write-Host "Compte pret ($sid). Son mot de passe aleatoire n'est affiche nulle part."

Etape 'Droits du compte'
$tmp = Join-Path $env:TEMP ('ap-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    & secedit.exe /export /cfg "$tmp\actuel.inf" /areas USER_RIGHTS | Out-Null
    $actuel = Get-Content "$tmp\actuel.inf"
    $droits = 'SeBackupPrivilege', 'SeBatchLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight', 'SeDenyNetworkLogonRight'
    $lignes = foreach ($d in $droits) {
        $l = $actuel | Where-Object { $_ -match "^$d\s*=" } | Select-Object -First 1
        $membres = if ($l) { ($l -split '=', 2)[1].Trim() } else { '' }
        if ($membres -notmatch [regex]::Escape("*$sid")) { $membres = (@($membres, "*$sid") | Where-Object { $_ }) -join ',' }
        "$d = $membres"
    }
    $inf = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]') + $lignes
    Set-Content -Path "$tmp\nouveau.inf" -Value $inf -Encoding Unicode
    & secedit.exe /configure /db "$tmp\ap.sdb" /cfg "$tmp\nouveau.inf" /areas USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit a echoue (code $LASTEXITCODE)" }
} finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host 'Sauvegarde de fichiers (lecture seule des ACL), execution en tache planifiee ; ouverture de session locale, RDP et reseau refusees.'

Etape 'Fichiers de l''agent'
New-Item -ItemType Directory -Path $Dossier -Force | Out-Null
& icacls.exe $Dossier /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${sid}:(OI)(CI)RX" | Out-Null
Set-Content -Path (Join-Path $Dossier 'AuditAgent.cs') -Value $Source -Encoding UTF8
[AuditAgent.Outils]::EcrireCle((Join-Path $Dossier 'cle.bin'), $rep.cle)
$config = [ordered]@{ Url = $Url; Serveur = $IdServeur; Empreinte = $Empreinte; Racines = @($locales); Conformes = $Conformes }
Set-Content -Path (Join-Path $Dossier 'config.json') -Value ($config | ConvertTo-Json) -Encoding UTF8
$scan = @'
__SCAN__
'@
Set-Content -Path (Join-Path $Dossier 'Scan-NTFS.ps1') -Value $scan -Encoding UTF8
$journal = Join-Path $Dossier 'dernier-envoi.txt'
Set-Content -Path $journal -Value 'Pas encore execute.' -Encoding UTF8
& icacls.exe $journal /grant "*${sid}:M" | Out-Null

Etape 'Tache planifiee'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Dossier\Scan-NTFS.ps1`""
$quand = New-ScheduledTaskTrigger -Daily -At $Heure
$options = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 8) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $NomTache -Action $action -Trigger $quand -Settings $options -User "$env:COMPUTERNAME\$NomCompte" -Password $mdp -RunLevel Limited -Force | Out-Null
$mdp = $null
Write-Host "Tache '$NomTache' : chaque jour a $Heure, sous le compte $NomCompte."
Start-ScheduledTask -TaskName $NomTache
Write-Host "`nAgent installe. Premier scan lance : le resultat apparaitra dans la plateforme (Anomalies, Audits) a la fin du scan." -ForegroundColor Green
Write-Host "Suivi local : $journal"
Write-Host 'Si une GPO definit les droits Sauvegarder des fichiers ou Ouvrir une session en tant que tache, ajoutez-y aussi ce compte local.' -ForegroundColor Yellow
}
