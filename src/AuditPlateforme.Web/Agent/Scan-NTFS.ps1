# Plateforme d'audit : scan NTFS local (tache planifiee, compte svc-auditntfs).
$ErrorActionPreference = 'Stop'
$dossier = Split-Path -Parent $MyInvocation.MyCommand.Path
$journal = Join-Path $dossier 'dernier-envoi.txt'
try {
    $cfg = Get-Content (Join-Path $dossier 'config.json') -Raw | ConvertFrom-Json
    Add-Type -Path (Join-Path $dossier 'AuditAgent.cs') -ReferencedAssemblies System.Security
    [AuditAgent.Outils]::Initialiser($cfg.Empreinte)
    $cle = [AuditAgent.Outils]::LireCle((Join-Path $dossier 'cle.bin'))
    $json = [AuditAgent.Scan]::Executer([string[]]@($cfg.Racines), [string[]]@($cfg.Conformes), $env:COMPUTERNAME)
    $r = [AuditAgent.Outils]::EnvoyerSigne("$($cfg.Url)/api/agent/resultat", $cfg.Serveur, $cle, $json)
    Set-Content -Path $journal -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' OK ' + $r) -Encoding UTF8
}
catch {
    Set-Content -Path $journal -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ECHEC ' + $_.Exception.Message) -Encoding UTF8
    exit 1
}
