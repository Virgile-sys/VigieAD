# VigieAD: file server agent (scheduled task every 5 minutes, runs as SYSTEM; only administrators and SYSTEM can change its files).
# Asks the platform whether to scan. The reply, signed by the platform, only contains a scan order
# and a simple configuration, validated here and then by the agent: never code or commands.
$ErrorActionPreference = 'Stop'
$dossier = Split-Path -Parent $MyInvocation.MyCommand.Path
$etat = Join-Path $dossier 'State'
$journal = Join-Path $etat 'last-run.txt'
$marque = Join-Path $etat 'last-scan.txt'
function Noter([string]$t) { Set-Content -Path $journal -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $t) -Encoding UTF8 }
function Liste($v, [string]$motif, [int]$longueur) {
    if ($null -eq $v) { return ,@() }
    $l = @($v)
    if ($l.Count -gt 50) { throw 'Configuration refused: more than 50 items.' }
    foreach ($x in $l) { if ($x -isnot [string] -or $x.Length -gt $longueur -or $x -notmatch $motif) { throw 'Configuration refused: invalid value.' } }
    return ,([string[]]$l)
}

# One run at a time (the task already ignores concurrent instances).
try { $verrou = [IO.File]::Open((Join-Path $etat 'agent.lock'), 'OpenOrCreate', 'ReadWrite', 'None') } catch { exit 0 }
try {
    $cfg = Get-Content (Join-Path $dossier 'config.json') -Raw | ConvertFrom-Json
    Add-Type -Path (Join-Path $dossier 'AuditAgent.dll')
    [AuditAgent.Outils]::Initialiser()
    $cle = [AuditAgent.Outils]::LireCle((Join-Path $dossier 'key.bin'))
    $url = [string]$cfg.Url; $id = [string]$cfg.Server
    function Signaler([string]$etatAgent, [string]$message) {
        $m = if ($message.Length -gt 1200) { $message.Substring(0, 1200) } else { $message }
        $corps = '{"v":2,"agent":' + [AuditAgent.Outils]::Json([AuditAgent.Outils]::Version) + ',"etat":' + [AuditAgent.Outils]::Json($etatAgent) + ',"message":' + [AuditAgent.Outils]::Json($m) + '}'
        try { $null = [AuditAgent.Outils]::EnvoyerSigne($url, '/api/agent/consigne', $id, $cle, $corps, 60000) } catch { }
    }

    $corps = '{"v":2,"agent":' + [AuditAgent.Outils]::Json([AuditAgent.Outils]::Version) + ',"etat":"attente","message":""}'
    $c = [AuditAgent.Outils]::EnvoyerSigne($url, '/api/agent/consigne', $id, $cle, $corps, 60000) | ConvertFrom-Json
    if (-not ($c.scan -is [bool] -and $c.scan)) { exit 0 }

    # Strict validation: only these keys are read, with their expected type; any other field is ignored.
    $motifScan = [string]$c.motif
    if ($motifScan -ne 'demande' -and $motifScan -ne 'quotidien') { throw 'Configuration refused: unknown reason.' }
    if ($c.partagesAuto -isnot [bool]) { throw 'Configuration refused: partagesAuto.' }
    $racines = Liste $c.racines '^(\\\\[^\\/:*?"<>|]+\\[^\\/:*?"<>|]+(\\[^\\/:*?"<>|]+)*\\?|[A-Za-z]:\\([^\\/:*?"<>|]+\\?)*)$' 1000
    $exclusions = Liste $c.exclusions '^(\\\\[^\\/:*?"<>|]+\\[^\\/:*?"<>|]+(\\[^\\/:*?"<>|]+)*\\?|[A-Za-z]:\\([^\\/:*?"<>|]+\\?)*|[^\\/:*?"<>|]{1,80})$' 1000
    $conformes = Liste $c.conformes '^[A-Za-z0-9.-]{1,255}$' 255

    # At most one on-demand scan per 30 minutes, enforced here whatever the request.
    if ($motifScan -eq 'demande' -and (Test-Path $marque)) {
        $dernier = (Get-Item $marque).LastWriteTimeUtc
        if (((Get-Date).ToUniversalTime() - $dernier).TotalMinutes -lt 30) { Signaler 'refus' 'On-demand scan refused by the agent: a scan already ran less than 30 minutes ago.'; exit 0 }
    }
    Set-Content -Path $marque -Value (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') -Encoding UTF8
    Noter ("Scan running (" + $(if ($motifScan -eq 'demande') { 'on demand' } else { 'daily' }) + ')')
    try {
        $messages = New-Object 'System.Collections.Generic.List[string]'
        $exclus = New-Object 'System.Collections.Generic.List[string]'
        $partages = [AuditAgent.Partages]::Lister()
        $liste = [AuditAgent.Partages]::Racines($c.partagesAuto, $racines, $exclusions, $env:COMPUTERNAME, $partages, $exclus, $messages)
        if ($liste.Count -eq 0) { throw 'No folder to scan: check the configuration (paths or shares) in the platform.' }
        $json = [AuditAgent.Scan]::Executer($liste, $exclus, $conformes, $env:COMPUTERNAME, $messages)
        $r = [AuditAgent.Outils]::EnvoyerSigne($url, '/api/agent/resultat', $id, $cle, $json, 600000)
        Noter ('OK ' + $r)
    }
    # Useful message only, without the PowerShell wrapper ("Exception calling ... with 6 argument(s)").
    catch { $err = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }; Signaler 'echec' $err; throw }
}
catch {
    Noter ('FAILED ' + $_.Exception.Message)
    exit 1
}
finally { if ($verrou) { $verrou.Dispose() } }
