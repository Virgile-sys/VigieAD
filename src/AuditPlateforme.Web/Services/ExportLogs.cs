using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AuditPlateforme.Web.Data;
using ObjectId = LiteDB.ObjectId;

namespace AuditPlateforme.Web.Services;

// ---------------------------------------------------------------- Mise en forme

public static class FormatLogs
{
    /// <summary>GELF 1.1. Tous les champs propres a VigieAD sont des chaines (Graylog ignore les booleens, et un type different entre GELF et Syslog ferait un conflit d'index).</summary>
    public static byte[] Gelf(EvenementJournal e, string hote, int max = 4000)
    {
        var (c, niveau, resultat) = CatalogueJournal.Classer(e);
        var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            w.WriteStartObject();
            w.WriteString("version", "1.1");
            w.WriteString("host", hote);
            w.WriteString("short_message", Message(e, max));
            w.WriteNumber("timestamp", new DateTimeOffset(Utc(e.Date)).ToUnixTimeMilliseconds() / 1000m);
            w.WriteNumber("level", niveau);
            foreach (var (nom, valeur) in Champs(e, c, resultat, max)) w.WriteString("_" + nom, valeur);
            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    /// <summary>
    /// Syslog RFC 5424, sans cadrage. Pas de BOM (voir le dossier : Graylog le garderait dans le message).
    /// 32473 est le numero d'entreprise reserve aux exemples (RFC 5612), faute de numero IANA propre.
    /// </summary>
    public static byte[] Syslog(EvenementJournal e, string hote, int facilite, int maxOctets)
    {
        var (c, niveau, resultat) = CatalogueJournal.Classer(e);
        for (var max = 6000; ; max /= 2)
        {
            var sd = new StringBuilder("[vigiead@32473");
            foreach (var (nom, valeur) in Champs(e, c, resultat, max))
                sd.Append(' ').Append(nom).Append("=\"").Append(valeur.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("]", "\\]")).Append('"');
            sd.Append(']');
            var o = Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture,
                $"<{facilite * 8 + niveau}>1 {Utc(e.Date):yyyy-MM-dd'T'HH:mm:ss.fff'Z'} {Ascii(hote, 255)} VigieAD - {Ascii(c.Code, 32)} {sd} {Message(e, max)}"));
            if (o.Length <= maxOctets || max < 50) return o;
        }
    }

    /// <summary>Auteurs internes : identifiants stables, jamais traduits. Les vrais comptes passent tels quels.</summary>
    private static readonly Dictionary<string, string> Auteurs = new(StringComparer.Ordinal)
    {
        ["Admin (compte de secours)"] = "breakglass-admin", ["Serveur (localhost)"] = "local-server", ["(assistant local)"] = "local-setup",
        ["(moteur d'audit)"] = "audit-engine", ["Agent"] = "agent", ["Système"] = "system", ["(VigieAD)"] = "system",
    };

    private static IEnumerable<(string, string)> Champs(EvenementJournal e, CatalogueJournal.Type c, string resultat, int max)
    {
        yield return ("vigiead_event_code", c.Code);
        yield return ("vigiead_event_category", c.Categorie);
        yield return ("vigiead_event_outcome", resultat);
        yield return ("vigiead_event_uid", e.Id.ToString());
        yield return ("vigiead_action", Propre(Traducteur.LibreServeur(e.Action), 300));
        var detail = Propre(Traducteur.LibreServeur(e.Detail ?? ""), max);
        if (detail != "") yield return ("vigiead_detail", detail);
        if (!string.IsNullOrEmpty(e.Utilisateur)) yield return ("vigiead_user", Propre(Auteurs.GetValueOrDefault(e.Utilisateur, e.Utilisateur), 320));
        if (Ip(e.AdresseIp) is { } ip) yield return ("vigiead_source_ip", ip);
        yield return ("vigiead_version", Supervision.VersionApplication);
    }

    private static string Message(EvenementJournal e, int max)
    {
        var action = Propre(Traducteur.LibreServeur(e.Action), 300);
        var detail = Propre(Traducteur.LibreServeur(e.Detail ?? ""), max);
        // Ne jamais envoyer un message vide : Graylog le rejetterait apres avoir repondu 202.
        return (action == "" ? "VigieAD" : action) + (detail == "" ? "" : " - " + detail);
    }

    /// <summary>Une seule ligne, sans caractere de controle (injection de lignes de log, octet nul = fin de message GELF TCP), coupee sans casser un caractere.</summary>
    public static string Propre(string s, int max)
    {
        var sb = new StringBuilder(Math.Min(s.Length, max));
        foreach (var r in s.EnumerateRunes())
        {
            var espace = Rune.IsControl(r) || r.Value is 0x2028 or 0x2029;
            if (espace) { if (sb.Length > 0 && sb[^1] != ' ') sb.Append(' '); }
            else sb.Append(r.ToString());
            if (sb.Length >= max) { sb.Append('…'); break; }
        }
        return sb.ToString().Trim();
    }

    // LiteDB rend les dates en heure locale : toujours repasser en UTC.
    private static DateTime Utc(DateTime d) => d.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(d, DateTimeKind.Utc) : d.ToUniversalTime();
    private static string? Ip(string? v) => IPAddress.TryParse(v, out var ip) ? (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString() : null;
    private static string Ascii(string v, int max)
    {
        var s = new string(v.Where(ch => ch is > ' ' and < (char)127).Take(max).ToArray());
        return s == "" ? "-" : s;
    }
}

// ---------------------------------------------------------------- Regles de saisie

/// <summary>Controle d'une destination (page et import de configuration). Renvoie null si valide, sinon le message.</summary>
public static class ReglesExportLogs
{
    // En-tetes geres par HttpClient ou porteurs de sens pour le transport : jamais saisissables.
    private static readonly HashSet<string> EnTetesInterdits = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Content-Length", "Content-Type", "Content-Encoding", "Transfer-Encoding", "Connection", "Keep-Alive",
        "Expect", "Upgrade", "TE", "Trailer", "Cookie", "Proxy-Authorization", "Proxy-Connection",
    };

    private static readonly System.Text.RegularExpressions.Regex NomEnTete = new("^[A-Za-z0-9-]{1,64}$");

    public static string NormaliserEmpreinte(string? v) => new string((v ?? "").Where(c => c is not (':' or ' ' or '-')).ToArray()).ToUpperInvariant();

    public static bool NomEnTeteValide(string v) => NomEnTete.IsMatch(v) && !EnTetesInterdits.Contains(v) && !v.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase);

    public static bool ValeurEnTeteValide(string v) => v.Length is >= 1 and <= 2048 && !v.Any(char.IsControl);

    public static string? Erreur(DestinationLogs d)
    {
        if (d.Id is not (DestinationLogs.Gelf or DestinationLogs.Syslog)) return "Format inconnu.";
        if (!Valider.Hote(d.Hote)) return "Adresse du serveur invalide : nom DNS ou adresse IPv4.";
        if (d.Port is < 1 or > 65535) return "Port invalide (1 à 65535).";
        if (!DestinationLogs.Transports(d.Id).Contains(d.Transport)) return "Mode d'envoi invalide.";
        if (d.Empreinte != "" && (d.Empreinte.Length != 64 || !d.Empreinte.All(Uri.IsHexDigit))) return "Empreinte invalide : 64 caractères hexadécimaux (SHA-256).";
        if (d.Empreinte != "" && !d.Chiffre) return "L'empreinte ne sert qu'avec un mode chiffré.";
        if (d.Id == DestinationLogs.Syslog && d.Facilite is not (10 or 13) and not (>= 16 and <= 23)) return "Facilité invalide.";
        if (d.EnTeteNom != "" && (d.Id != DestinationLogs.Gelf || d.Transport != DestinationLogs.Https)) return "L'en-tête d'authentification ne sert qu'en GELF HTTPS.";
        if (d.EnTeteNom != "" && !NomEnTeteValide(d.EnTeteNom)) return "Nom d'en-tête invalide : lettres, chiffres et tirets, hors en-têtes réservés.";
        return null;
    }
}

// ---------------------------------------------------------------- Envoi

/// <summary>Envoie un lot, dans l'ordre. Leve une exception au premier echec ; valide(n) confirme les n premiers messages.</summary>
public static class TransportLogs
{
    private static readonly TimeSpan Delai = TimeSpan.FromSeconds(10);

    public static async Task EnvoyerAsync(DestinationLogs d, string? valeurEnTete, string source, IReadOnlyList<EvenementJournal> lot, Action<int> valide, CancellationToken ct)
    {
        switch (d.Transport)
        {
            case DestinationLogs.Https when d.Id == DestinationLogs.Gelf: await HttpAsync(d, valeurEnTete, source, lot, valide, ct); break;
            case DestinationLogs.Udp when d.Id == DestinationLogs.Syslog: await UdpAsync(d, source, lot, valide, ct); break;
            case DestinationLogs.Tcp or DestinationLogs.TcpTls: await TcpAsync(d, source, lot, valide, ct); break;
            default: throw new InvalidOperationException("Transport d'export non pris en charge.");
        }
    }

    private static async Task HttpAsync(DestinationLogs d, string? valeurEnTete, string source, IReadOnlyList<EvenementJournal> lot, Action<int> valide, CancellationToken ct)
    {
        using var h = new SocketsHttpHandler
        {
            // Ni redirection ni proxy : l'en-tete d'authentification ne part que vers la destination choisie.
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false, ConnectTimeout = Delai,
            SslOptions = OptionsTls(d),
        };
        using var client = new HttpClient(h) { Timeout = Delai * 2 };
        var url = new UriBuilder("https", d.Hote, d.Port, "/gelf").Uri;
        for (int i = 0, max = 4000; i < lot.Count; )
        {
            // Un message par requete : sans « Enable Bulk Receiving », Graylog ne lit que le premier et repond quand meme 202.
            using var q = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(FormatLogs.Gelf(lot[i], source, max)) };
            q.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            if (d.EnTeteNom != "" && !string.IsNullOrEmpty(valeurEnTete)) q.Headers.TryAddWithoutValidation(d.EnTeteNom, valeurEnTete);
            using var r = await client.SendAsync(q, ct);
            // Taille refusee (« Max. HTTP chunk size » abaisse dans Graylog) : detail raccourci, sinon ce message bloquerait la file.
            if (r.StatusCode == HttpStatusCode.RequestEntityTooLarge && max > 100) { max /= 4; continue; }
            if (!r.IsSuccessStatusCode) throw new HttpRequestException($"HTTP {(int)r.StatusCode}", null, r.StatusCode);
            valide(++i);
            max = 4000;
        }
    }

    private static async Task TcpAsync(DestinationLogs d, string source, IReadOnlyList<EvenementJournal> lot, Action<int> valide, CancellationToken ct)
    {
        using var limite = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limite.CancelAfter(Delai * 3);
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(d.Hote, d.Port, limite.Token);
        await using var reseau = tcp.GetStream();
        SslStream? tls = null;
        Stream flux = reseau;
        if (d.Transport == DestinationLogs.TcpTls)
        {
            tls = new SslStream(reseau, leaveInnerStreamOpen: true);
            await tls.AuthenticateAsClientAsync(OptionsTls(d), limite.Token);
            flux = tls;
        }
        try
        {
            foreach (var e in lot)
            {
                if (d.Id == DestinationLogs.Gelf)
                {
                    // GELF TCP : ni compression ni decoupage, octet nul en fin de message.
                    await flux.WriteAsync(FormatLogs.Gelf(e, source), limite.Token);
                    await flux.WriteAsync(new byte[] { 0 }, limite.Token);
                }
                else
                {
                    // RFC 5425 / 6587 : longueur en octets, espace, message.
                    var m = FormatLogs.Syslog(e, source, d.Facilite, 8192);
                    await flux.WriteAsync(Encoding.ASCII.GetBytes(m.Length.ToString(CultureInfo.InvariantCulture) + " "), limite.Token);
                    await flux.WriteAsync(m, limite.Token);
                }
            }
            await flux.FlushAsync(limite.Token);
            // Pas d'accuse de reception en TCP : on ferme notre cote et on attend que le serveur ferme le sien,
            // ce qu'il ne fait qu'apres avoir lu tous les octets. Une connexion coupee leve une exception, et le lot repart.
            if (tls is not null) await tls.ShutdownAsync();
            tcp.Client.Shutdown(SocketShutdown.Send);
            var tampon = new byte[256];
            using var fin = CancellationTokenSource.CreateLinkedTokenSource(limite.Token);
            fin.CancelAfter(Delai);
            while (await reseau.ReadAsync(tampon, fin.Token) > 0) { }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException("Délai dépassé."); }
        finally { if (tls is not null) await tls.DisposeAsync(); }
        valide(lot.Count);
    }

    private static async Task UdpAsync(DestinationLogs d, string source, IReadOnlyList<EvenementJournal> lot, Action<int> valide, CancellationToken ct)
    {
        using var udp = new UdpClient();
        udp.Connect(d.Hote, d.Port);
        for (var i = 0; i < lot.Count; i++)
        {
            await udp.SendAsync(FormatLogs.Syslog(lot[i], source, d.Facilite, 1400), ct);
            valide(i + 1);
        }
    }

    private static SslClientAuthenticationOptions OptionsTls(DestinationLogs d) => new()
    {
        TargetHost = d.Hote,
        // Versions TLS : choix du systeme. Ne pas en fixer ici.
        // Revocation en ligne, mais bornee a 5 s : un serveur CRL/OCSP injoignable ne doit pas faire expirer chaque envoi.
        CertificateChainPolicy = new X509ChainPolicy
        {
            RevocationMode = X509RevocationMode.Online,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(5),
        },
        RemoteCertificateValidationCallback = (expediteur, cert, chaine, erreurs) =>
        {
            if (cert is null) return false;
            if (d.Empreinte != "")
                return string.Equals(cert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256), d.Empreinte, StringComparison.OrdinalIgnoreCase);
            // Chaine, nom et dates exiges ; seule une liste de revocation injoignable est toleree (meme regle que la messagerie).
            return EnvoiMail.RevocationInjoignableToleree(expediteur, cert, chaine, erreurs);
        },
    };
}

// ---------------------------------------------------------------- File d'attente et service

/// <summary>
/// File d'attente en base. Appelee par BaseDonnees.AjouterEvenement : TOUTE entree du journal passe par la,
/// y compris celles du Planificateur (purges), qui ecrivaient directement dans la collection.
/// </summary>
public sealed class ExportLogs : BackgroundService
{
    public const int MaxEnAttente = 50_000;
    private const int TailleLot = 100;
    private static readonly TimeSpan AttenteMax = TimeSpan.FromMinutes(5);

    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly ILogger<ExportLogs> _log;
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _reveils = new();

    public ExportLogs(BaseDonnees db, ProtecteurSecrets secrets, ILogger<ExportLogs> log)
    { _db = db; _secrets = secrets; _log = log; _db.EvenementAjoute += Reveiller; }

    public static string Source { get; } = NomSource();

    /// <summary>A appeler aussi apres l'enregistrement des reglages, pour reessayer tout de suite.</summary>
    public void Reveiller()
    {
        foreach (var s in _reveils.Values) { try { if (s.CurrentCount == 0) s.Release(); } catch (SemaphoreFullException) { } }
    }

    protected override Task ExecuteAsync(CancellationToken arret)
        => Task.WhenAll(new[] { DestinationLogs.Gelf, DestinationLogs.Syslog }.Select(id => Task.Run(() => BoucleAsync(id, arret), arret)));

    // Une boucle par destination : un Graylog arrete ne retient pas le serveur Syslog, et inversement.
    private async Task BoucleAsync(string id, CancellationToken arret)
    {
        var reveil = _reveils.GetOrAdd(id, _ => new SemaphoreSlim(0, 1));
        var echecs = 0;
        while (!arret.IsCancellationRequested)
        {
            var attente = TimeSpan.FromSeconds(30);
            try
            {
                if (_db.LireDestinationLogs(id) is { Active: true } d)
                {
                    Plafonner(id);
                    var lot = _db.LogsEnAttente.Query().Where(x => x.Reste.Contains(id)).OrderBy(x => x.Id).Limit(TailleLot).ToList();
                    if (lot.Count > 0)
                    {
                        var confirmes = 0;
                        try
                        {
                            await TransportLogs.EnvoyerAsync(d, _secrets.Lire(d.EnTeteValeurProtegee), Source, lot.Select(x => x.Evenement).ToList(), n => confirmes = n, arret);
                            echecs = 0;
                            attente = TimeSpan.Zero;
                        }
                        finally { Confirmer(id, lot.Take(confirmes)); }
                        Reussi(id);
                    }
                }
                else echecs = 0;
            }
            catch (OperationCanceledException) when (arret.IsCancellationRequested) { return; }
            catch (Exception e)
            {
                echecs++;
                attente = TimeSpan.FromSeconds(Math.Min(AttenteMax.TotalSeconds, 5 * Math.Pow(2, Math.Min(echecs - 1, 6))));
                try { EnEchec(id, e); } catch (Exception e2) { _log.LogError(e2, Traducteur.Log("Export des logs")); }
            }
            try
            {
                // En echec, une nouvelle entree ne raccourcit pas l'attente.
                if (echecs > 0) await Task.Delay(attente, arret);
                else if (attente > TimeSpan.Zero) await reveil.WaitAsync(attente, arret);
            }
            catch (OperationCanceledException) { return; }
        }
    }

    private void Confirmer(string id, IEnumerable<LogEnAttente> recus)
    {
        var n = 0;
        foreach (var x in recus) { _db.RetirerLogEnAttente(x.Id, id); n++; }
        if (n > 0) _db.ModifierEtatExport(id, s => { s.Envoyes += n; s.DernierSucces = DateTime.UtcNow; });
    }

    // Une seule entree au journal par panne et une au retablissement : pas de boucle « l'echec d'envoi cree un log a envoyer ».
    private void EnEchec(string id, Exception e)
    {
        var premier = false;
        var message = Expliquer(e);
        _db.ModifierEtatExport(id, s => { premier = s.EnEchecDepuis is null; s.EnEchecDepuis ??= DateTime.UtcNow; s.DerniereErreur = message; });
        if (premier) _db.AjouterEvenement(new EvenementJournal { Utilisateur = "(VigieAD)", Action = "Export des logs interrompu", Detail = $"{id.ToUpperInvariant()} : {message}" });
    }

    private void Reussi(string id)
    {
        var retabli = false;
        _db.ModifierEtatExport(id, s => { retabli = s.EnEchecDepuis is not null; s.EnEchecDepuis = null; s.DerniereErreur = ""; });
        if (retabli) _db.AjouterEvenement(new EvenementJournal { Utilisateur = "(VigieAD)", Action = "Export des logs rétabli", Detail = id.ToUpperInvariant() });
    }

    private readonly ConcurrentDictionary<string, DateTime> _dernierPlafond = new();

    private void Plafonner(string id)
    {
        // Comptage complet de la file : une fois par minute au plus, pas a chaque lot.
        if (_dernierPlafond.TryGetValue(id, out var dp) && DateTime.UtcNow - dp < TimeSpan.FromMinutes(1)) return;
        _dernierPlafond[id] = DateTime.UtcNow;
        var total = _db.LogsEnAttente.Count(x => x.Reste.Contains(id));
        if (total <= MaxEnAttente) return;
        // On libere 5 % d'un coup : une seule entree au journal par vague.
        var n = total - MaxEnAttente + MaxEnAttente / 20;
        foreach (var x in _db.LogsEnAttente.Query().Where(x => x.Reste.Contains(id)).OrderBy(x => x.Id).Limit(n).ToList()) _db.RetirerLogEnAttente(x.Id, id);
        _db.ModifierEtatExport(id, s => { s.Abandonnes += n; s.DernierAbandon = DateTime.UtcNow; });
        _db.AjouterEvenement(new EvenementJournal { Utilisateur = "(VigieAD)", Action = "Export des logs : entrées abandonnées", Detail = $"{id.ToUpperInvariant()} : {n} entrée(s) non exportée(s), file d'attente pleine" });
    }

    /// <summary>Bouton « Tester » : essaie les reglages saisis, sans passer par la file. Renvoie null si accepte, sinon l'explication.</summary>
    public async Task<string?> TesterAsync(DestinationLogs d, string? valeurEnTete, string auteur, CancellationToken ct)
    {
        try
        {
            await TransportLogs.EnvoyerAsync(d, valeurEnTete, Source,
                new[] { new EvenementJournal { Utilisateur = auteur, Action = "Test d'export des logs", Detail = "Message de test envoyé depuis VigieAD" } }, _ => { }, ct);
            return null;
        }
        catch (Exception e) when (!ct.IsCancellationRequested) { return Expliquer(e); }
    }

    /// <summary>Message court et sans secret (jamais le message brut d'une requete, qui pourrait citer l'en-tete).</summary>
    public static string Expliquer(Exception e)
    {
        for (var x = e; x is not null; x = x.InnerException)
            switch (x)
            {
                case HttpRequestException { StatusCode: HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden }: return "Authentification refusée : vérifiez le nom et la valeur de l'en-tête.";
                case HttpRequestException { StatusCode: HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed }: return "Le serveur répond, mais pas comme une entrée GELF HTTP : vérifiez le port.";
                case HttpRequestException { StatusCode: { } s }: return $"Le serveur a répondu HTTP {(int)s}.";
                case System.Security.Authentication.AuthenticationException: return "Connexion chiffrée refusée : certificat non approuvé, nom différent, ou port sans TLS.";
                case SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain }: return "Nom du serveur introuvable (DNS).";
                case SocketException { SocketErrorCode: SocketError.ConnectionRefused }: return "Connexion refusée : aucun service n'écoute sur ce port.";
                case SocketException { SocketErrorCode: SocketError.TimedOut or SocketError.HostUnreachable or SocketError.NetworkUnreachable }: return "Serveur injoignable : vérifiez l'adresse et le pare-feu.";
                case TimeoutException or OperationCanceledException: return "Le serveur n'a pas répondu à temps : vérifiez l'adresse, le port et le pare-feu.";
            }
        return "Connexion interrompue par le serveur : vérifiez le port et le chiffrement choisis.";
    }

    private static string NomSource()
    {
        try
        {
            var dom = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().DomainName;
            return Environment.MachineName + (string.IsNullOrEmpty(dom) ? "" : "." + dom);
        }
        catch (System.Net.NetworkInformation.NetworkInformationException) { return Environment.MachineName; }
    }
}
