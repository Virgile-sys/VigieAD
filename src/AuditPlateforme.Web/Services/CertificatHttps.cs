using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Certificat HTTPS du site. Le site ne detient aucun droit sur les certificats : il observe le certificat
/// qu'il presente, lit l'etat ecrit par la tache de renouvellement et genere le script qu'un administrateur
/// du serveur lance une fois. Ce script installe une tache planifiee SYSTEM qui demande et renouvelle le
/// certificat aupres de la PKI du domaine.
/// </summary>
public sealed partial class CertificatHttps
{
    public const int JoursAvantRenouvellement = 30;
    public const string NomTache = "AuditPlateforme - Certificat HTTPS";
    public const string CookieIgnore = "__Host-AuditPlateforme-BandeauCertificat";

    public sealed record Presente(string Sujet, string Emetteur, DateTime Expiration, string Empreinte, IReadOnlyList<string> Noms, bool AutoSigne)
    {
        public bool ARenouveler => AutoSigne || Expiration < DateTime.Now.AddDays(JoursAvantRenouvellement);
    }

    public sealed record EtatTache(DateTime? Date, string Resultat, string Message, DateTime? Expiration, string? Emetteur);

    private readonly CheminsApplication _chemins;
    private readonly ILogger<CertificatHttps> _log;
    private readonly object _verrou = new();
    private (string Cle, DateTime Le, Presente? Valeur)? _cache;
    private int _sondageEnCours;

    public CertificatHttps(CheminsApplication chemins, ILogger<CertificatHttps> log) { _chemins = chemins; _log = log; }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\\[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}$")]
    private static partial Regex RegexAutorite();
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]
    private static partial Regex RegexModele();
    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,64}$")]
    private static partial Regex RegexNomSite();

    public static bool AutoriteValide(string? v) => v is not null && RegexAutorite().IsMatch(v);
    public static bool ModeleValide(string? v) => v is not null && RegexModele().IsMatch(v);

    /// <summary>Nom du site et du pool IIS (l'installateur leur donne le meme nom).</summary>
    public static string NomSite()
    {
        var pool = Environment.GetEnvironmentVariable("APP_POOL_ID");
        return pool is not null && RegexNomSite().IsMatch(pool) ? pool : "AuditPlateforme";
    }

    /// <summary>Nom d'hote et port sous lesquels le site est publie.</summary>
    public static (string Hote, int Port) Cible(Parametres p, HttpRequest r)
    {
        var adresse = string.IsNullOrWhiteSpace(p.AdresseSite) ? r.Host.Value ?? "localhost" : p.AdresseSite;
        var morceaux = adresse.Split(':', 2);
        var port = morceaux.Length == 2 && int.TryParse(morceaux[1], out var n) ? n : (r.Host.Port ?? 443);
        if (string.IsNullOrWhiteSpace(p.AdresseSite) && r.Host.Port is null) port = 443;
        return (morceaux[0], port);
    }

    /// <summary>Certificat presente, depuis le cache (rafraichi en arriere-plan toutes les 10 minutes).</summary>
    public Presente? EnCache(string hote, int port)
    {
        var cle = hote + ":" + port;
        lock (_verrou)
        {
            if (_cache is { } c && c.Cle == cle && c.Le > DateTime.UtcNow.AddMinutes(-10)) return c.Valeur;
        }
        if (Interlocked.Exchange(ref _sondageEnCours, 1) == 0)
            _ = Task.Run(async () => { try { await SonderAsync(hote, port); } finally { Volatile.Write(ref _sondageEnCours, 0); } });
        lock (_verrou) return _cache is { } c2 && c2.Cle == cle ? c2.Valeur : null;
    }

    /// <summary>Se connecte au site lui-meme (127.0.0.1, avec le nom d'hote en SNI) pour lire son certificat.</summary>
    public async Task<Presente?> SonderAsync(string hote, int port)
    {
        Presente? resultat = null;
        try
        {
            using var delai = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(System.Net.IPAddress.Loopback, port, delai.Token);
            X509Certificate2? vu = null;
            // Lecture seule : aucune donnee n'est envoyee, le certificat n'est utilise que pour l'affichage.
            using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) => { if (cert is not null) vu = new X509Certificate2(cert); return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = hote }, delai.Token);
            if (vu is not null)
            {
                using (vu)
                {
                    var noms = new List<string>();
                    foreach (var ext in vu.Extensions)
                        if (ext is X509SubjectAlternativeNameExtension san) noms.AddRange(san.EnumerateDnsNames());
                    resultat = new Presente(vu.Subject, vu.Issuer, vu.NotAfter, vu.Thumbprint, noms,
                        vu.SubjectName.RawData.AsSpan().SequenceEqual(vu.IssuerName.RawData));
                }
            }
        }
        catch (Exception e) when (e is SocketException or IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException)
        {
            _log.LogDebug(e, "Lecture du certificat de {Hote}:{Port} impossible", hote, port);
        }
        lock (_verrou) _cache = (hote + ":" + port, DateTime.UtcNow, resultat);
        return resultat;
    }

    public void OublierCache() { lock (_verrou) _cache = null; }

    /// <summary>Dernier passage de la tache de renouvellement (null si elle n'a jamais tourne).</summary>
    public EtatTache? LireEtat()
    {
        try
        {
            var f = new FileInfo(_chemins.FichierEtatCertificat);
            if (!f.Exists || f.Length > 64 * 1024) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(f.FullName));
            var r = doc.RootElement;
            string? Txt(string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            DateTime? Dt(string n) => DateTime.TryParse(Txt(n), null, System.Globalization.DateTimeStyles.RoundtripKind, out var d) ? d.ToLocalTime() : null;
            return new EtatTache(Dt("Date"), Txt("Resultat") ?? "", Txt("Message") ?? "", Dt("Expiration"), Txt("Emetteur"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            _log.LogDebug(e, "Etat du certificat illisible");
            return null;
        }
    }

    /// <summary>
    /// Script a coller une fois dans PowerShell administrateur sur le serveur. Toutes les valeurs inserees
    /// ont ete validees par liste blanche (aucun guillemet, aucun caractere special PowerShell).
    /// </summary>
    public string GenererScript(Parametres p)
    {
        if (!AutoriteValide(p.CertAutorite) || !ModeleValide(p.CertModele) || p.CertNoms.Count == 0 || !p.CertNoms.All(Valider.Hote))
            throw new InvalidOperationException("Paramètres du certificat invalides.");
        var noms = string.Join(", ", p.CertNoms.Select(n => "'" + n + "'"));
        var renouvellement = ScriptRenouvellement
            .Replace("__AUTORITE__", p.CertAutorite)
            .Replace("__MODELE__", p.CertModele)
            .Replace("__NOMS__", noms)
            .Replace("__SITE__", NomSite())
            .Replace("__JOURS__", JoursAvantRenouvellement.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return ScriptInstallation
            .Replace("__OUTILS__", _chemins.Outils)
            .Replace("__AUTORITE__", p.CertAutorite)
            .Replace("__SITE__", NomSite())
            .Replace("__TACHE__", NomTache)
            .Replace("__RENOUVELLEMENT__", renouvellement.TrimEnd());
    }

    private const string ScriptInstallation = """
# Plateforme d'audit : certificat HTTPS depuis la PKI du domaine (a lancer une fois, PowerShell administrateur).
# Installe le script de renouvellement dans un dossier reserve aux administrateurs, obtient le certificat,
# puis programme une verification quotidienne executee par SYSTEM.
& {
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Ouvrez PowerShell en tant qu''administrateur puis recollez ce script.' -ForegroundColor Red; return }
$Outils = '__OUTILS__'
if (-not (Test-Path $Outils)) { Write-Host "Dossier $Outils absent : installez d'abord la version 0.3 ou plus de la plateforme." -ForegroundColor Red; return }

Write-Host '== Autorite de certification' -ForegroundColor Cyan
& certutil.exe -config '__AUTORITE__' -ping | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "L'autorite '__AUTORITE__' ne repond pas (nom, pare-feu, RPC/DCOM)." -ForegroundColor Red; return }
Write-Host 'Autorite joignable.'

$script = @'
__RENOUVELLEMENT__
'@
$fichier = Join-Path $Outils 'Renouveler-Certificat.ps1'
Set-Content -Path $fichier -Value $script -Encoding UTF8
& icacls.exe $Outils /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'IIS AppPool\__SITE__:(OI)(CI)R' | Out-Null

Write-Host '== Demande du certificat' -ForegroundColor Cyan
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fichier -Forcer
$etat = Get-Content (Join-Path $Outils 'certificat-etat.json') -Raw | ConvertFrom-Json
if ($etat.Resultat -ne 'Renouvele') { Write-Host "Echec : $($etat.Message)" -ForegroundColor Red; Write-Host 'Corrigez puis recollez ce script.'; return }
Write-Host $etat.Message -ForegroundColor Green

Write-Host '== Renouvellement automatique' -ForegroundColor Cyan
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$fichier`""
$quand = New-ScheduledTaskTrigger -Daily -At '04:30'
$qui = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$options = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
Register-ScheduledTask -TaskName '__TACHE__' -Action $action -Trigger $quand -Principal $qui -Settings $options -Force | Out-Null
Write-Host "Tache '__TACHE__' : verification chaque jour a 04:30, renouvellement 30 jours avant l'expiration." -ForegroundColor Green
}
""";

    private const string ScriptRenouvellement = """
# Renouvellement du certificat HTTPS de la plateforme d'audit (genere par la plateforme, menu Certificat HTTPS).
# Lance chaque jour par SYSTEM. Ne demande un certificat que s'il manque, s'il est auto-signe,
# s'il expire dans moins de __JOURS__ jours ou si ses noms ne correspondent plus.
param([switch]$Forcer)
$ErrorActionPreference = 'Stop'
$Autorite = '__AUTORITE__'
$Modele = '__MODELE__'
$Noms = @(__NOMS__)
$NomSite = '__SITE__'
$Etat = Join-Path $PSScriptRoot 'certificat-etat.json'
$Convivial = 'AuditPlateforme PKI ' + (Get-Date).ToString('yyyy-MM-dd HHmm')
$travail = Join-Path $env:TEMP ('AuditCert-' + [guid]::NewGuid().ToString('N'))
$actuel = $null

function Ecrire-Etat([string]$resultat, [string]$message, $cert) {
    $o = [ordered]@{ Date = (Get-Date).ToUniversalTime().ToString('o'); Resultat = $resultat; Message = $message
        Expiration = $(if ($cert) { $cert.NotAfter.ToUniversalTime().ToString('o') }); Emetteur = $(if ($cert) { $cert.Issuer }) }
    Set-Content -Path $Etat -Value ($o | ConvertTo-Json) -Encoding UTF8
}

try {
    Import-Module WebAdministration
    $liaison = Get-WebBinding -Name $NomSite -Protocol https | Select-Object -First 1
    if (-not $liaison) { throw "Le site $NomSite n'a pas de liaison HTTPS." }
    if ($liaison.certificateHash) { $actuel = Get-Item "Cert:\LocalMachine\My\$($liaison.certificateHash)" -ErrorAction SilentlyContinue }
    if (-not $Forcer -and $actuel -and $actuel.Subject -ne $actuel.Issuer -and $actuel.NotAfter -gt (Get-Date).AddDays(__JOURS__)) {
        $presents = @($actuel.DnsNameList | ForEach-Object { $_.Unicode })
        if (-not ($Noms | Where-Object { $presents -notcontains $_ })) {
            Ecrire-Etat 'AJour' ('Certificat valable jusqu''au ' + $actuel.NotAfter.ToString('dd/MM/yyyy') + '.') $actuel
            return
        }
    }

    New-Item -ItemType Directory -Path $travail -Force | Out-Null
    $san = ($Noms | ForEach-Object { "_continue_ = `"dns=$_&`"" }) -join "`r`n"
    $inf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject="CN=$($Noms[0])"
KeyAlgorithm=RSA
KeyLength=3072
Exportable=FALSE
MachineKeySet=TRUE
KeySpec=1
KeyUsage=0xa0
ProviderName="Microsoft RSA SChannel Cryptographic Provider"
ProviderType=12
HashAlgorithm=sha256
RequestType=PKCS10
FriendlyName="$Convivial"

[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.1

[Extensions]
2.5.29.17 = "{text}"
$san

[RequestAttributes]
CertificateTemplate=$Modele
"@
    $fInf = Join-Path $travail 'demande.inf'; $fReq = Join-Path $travail 'demande.req'; $fCer = Join-Path $travail 'certificat.cer'
    Set-Content -Path $fInf -Value $inf -Encoding ASCII
    $sortie = & certreq.exe -new -q -machine $fInf $fReq 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Creation de la demande impossible : $($sortie -join ' ')" }
    $sortie = & certreq.exe -submit -q -config $Autorite $fReq $fCer 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Demande refusee par l'autorite (droit Inscription sur le modele '$Modele' ?) : $($sortie -join ' ')" }
    if (-not (Test-Path $fCer)) { throw "Demande en attente d'approbation : desactivez l'approbation du gestionnaire sur le modele '$Modele'. $($sortie -join ' ')" }
    $sortie = & certreq.exe -accept -q -machine $fCer 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Installation du certificat impossible : $($sortie -join ' ')" }

    $empreinte = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($fCer)).Thumbprint
    $nouveau = Get-Item "Cert:\LocalMachine\My\$empreinte"
    if (-not $nouveau.HasPrivateKey) { throw 'Le certificat installe n''a pas de cle privee.' }

    try { $liaison.RemoveSslCertificate() } catch { }
    $liaison.AddSslCertificate($empreinte, 'My')

    # Ancien certificat : supprime seulement s'il a ete cree par la plateforme et n'est plus lie nulle part.
    if ($actuel -and $actuel.Thumbprint -ne $empreinte -and $actuel.FriendlyName -like 'AuditPlateforme*') {
        $encoreLie = Get-ChildItem IIS:\SslBindings | Where-Object { $_.Thumbprint -eq $actuel.Thumbprint }
        if (-not $encoreLie) { Remove-Item -Path "Cert:\LocalMachine\My\$($actuel.Thumbprint)" -DeleteKey -ErrorAction SilentlyContinue }
    }
    Ecrire-Etat 'Renouvele' ('Nouveau certificat emis par ' + $nouveau.Issuer + ', valable jusqu''au ' + $nouveau.NotAfter.ToString('dd/MM/yyyy') + '.') $nouveau
}
catch {
    Ecrire-Etat 'Echec' $_.Exception.Message $actuel
    exit 1
}
finally {
    Remove-Item $travail -Recurse -Force -ErrorAction SilentlyContinue
    # Demande restee en attente ou en echec : sa cle privee ne doit pas rester sur le serveur.
    Get-ChildItem Cert:\LocalMachine\REQUEST -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -eq $Convivial } |
        ForEach-Object { Remove-Item -Path $_.PSPath -DeleteKey -ErrorAction SilentlyContinue }
}
""";
}
