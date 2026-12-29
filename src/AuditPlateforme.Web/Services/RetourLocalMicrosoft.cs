using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.WebUtilities;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Connexion Microsoft d'un administrateur par le navigateur (code d'autorisation + PKCE), aupres de l'application publique
/// officielle « Microsoft Graph Command Line Tools », dont le retour est declare sur http://localhost (port libre, RFC 8252).
///
/// Remplace la connexion par code d'appareil (detournee par hameconnage et bloquee par les parametres de securite par defaut).
/// Garde-fous :
///  - demarrage uniquement depuis le serveur lui-meme (le retour arrive sur le « localhost » du navigateur) ;
///  - ecoute temporaire limitee a la boucle locale (127.0.0.1 et ::1), port choisi par le systeme, 10 minutes au plus,
///    fermee des le premier retour valide ;
///  - « state » aleatoire de 256 bits a usage unique, compare en temps constant (aucune injection de code par un tiers) ;
///  - PKCE S256 : le code intercepte est inutilisable sans le verificateur, qui ne quitte jamais la memoire du serveur ;
///  - le code et le jeton ne passent jamais par une page ni un script ; le jeton reste en memoire, jamais enregistre.
/// </summary>
public sealed class RetourLocalMicrosoft : IDisposable
{
    public static readonly TimeSpan Duree = TimeSpan.FromMinutes(10);
    private const string Autorite = "https://login.microsoftonline.com/organizations/oauth2/v2.0";
    private const int TailleMaxRequete = 8192;

    private readonly TcpListener _v4;
    private readonly TcpListener? _v6;
    private readonly CancellationTokenSource _arret = new();
    private readonly string _verificateur;
    private readonly string _retourNavigateur;
    private readonly object _verrou = new();
    private string? _code;
    private string? _erreur;

    public string State { get; }
    public string UriRetour { get; }
    public DateTime Expiration { get; } = DateTime.UtcNow + Duree;
    public string UrlAutorisation { get; }

    /// <summary>Vrai des que Microsoft a renvoye le navigateur (code ou erreur).</summary>
    public bool Recu { get { lock (_verrou) return _code is not null || _erreur is not null; } }

    /// <param name="etendues">Autorisations deleguees Microsoft Graph demandees.</param>
    /// <param name="retourNavigateur">Page de VigieAD (https://localhost...) vers laquelle le navigateur est renvoye ensuite.</param>
    public RetourLocalMicrosoft(IEnumerable<string> etendues, string retourNavigateur)
    {
        _retourNavigateur = retourNavigateur;
        State = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        _verificateur = Base64Url(RandomNumberGenerator.GetBytes(32));
        var defi = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(_verificateur)));

        _v4 = new TcpListener(IPAddress.Loopback, 0);
        _v4.Start(4);
        var port = ((IPEndPoint)_v4.LocalEndpoint).Port;
        try { _v6 = new TcpListener(IPAddress.IPv6Loopback, port); _v6.Start(4); }
        catch (SocketException) { _v6 = null; } // IPv6 desactive ou port pris : le navigateur se rabat sur 127.0.0.1
        UriRetour = $"http://localhost:{port}";

        UrlAutorisation = Autorite + "/authorize" + QueryString.Create(new Dictionary<string, string?>
        {
            ["client_id"] = EnregistrementEntra.ClientOutilGraph,
            ["response_type"] = "code",
            ["response_mode"] = "query",
            ["redirect_uri"] = UriRetour,
            ["scope"] = Portee(etendues),
            ["state"] = State,
            ["code_challenge"] = defi,
            ["code_challenge_method"] = "S256",
            ["prompt"] = "select_account",
        }).Value;

        _arret.CancelAfter(Duree);
        _ = Ecouter(_v4);
        if (_v6 is not null) _ = Ecouter(_v6);
    }

    private static string Portee(IEnumerable<string> etendues) => string.Join(' ', etendues.Select(e => "https://graph.microsoft.com/" + e));
    private static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private async Task Ecouter(TcpListener l)
    {
        while (!_arret.IsCancellationRequested)
        {
            TcpClient c;
            try { c = await l.AcceptTcpClientAsync(_arret.Token); }
            catch { return; }
            _ = Traiter(c);
        }
    }

    private async Task Traiter(TcpClient c)
    {
        using (c)
        {
            try
            {
                using var delai = CancellationTokenSource.CreateLinkedTokenSource(_arret.Token);
                delai.CancelAfter(TimeSpan.FromSeconds(10));
                var flux = c.GetStream();
                var tampon = new byte[TailleMaxRequete];
                var lu = 0;
                while (lu < tampon.Length)
                {
                    var n = await flux.ReadAsync(tampon.AsMemory(lu), delai.Token);
                    if (n == 0) break;
                    lu += n;
                    if (Encoding.ASCII.GetString(tampon, 0, lu).Contains("\r\n\r\n")) break;
                }
                var ligne = Encoding.ASCII.GetString(tampon, 0, lu).Split("\r\n")[0].Split(' ');
                if (ligne.Length != 3 || ligne[0] != "GET" || !ligne[1].StartsWith('/'))
                {
                    await Repondre(flux, "400 Bad Request", null, delai.Token);
                    return;
                }
                var q = QueryHelpers.ParseQuery(new Uri("http://localhost" + ligne[1]).Query);
                var state = q.TryGetValue("state", out var s) ? s.ToString() : "";
                if (state.Length != State.Length
                    || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(state), Encoding.ASCII.GetBytes(State)))
                {
                    // Requete etrangere (favicon, autre processus local...) : ignoree, l'ecoute continue.
                    await Repondre(flux, "404 Not Found", null, delai.Token);
                    return;
                }
                lock (_verrou)
                {
                    if (_code is null && _erreur is null)
                    {
                        if (q.TryGetValue("code", out var code) && code.ToString().Length is > 0 and < 4096) _code = code.ToString();
                        else
                        {
                            var e = q.TryGetValue("error", out var err) ? err.ToString() : "";
                            _erreur = e == "access_denied" ? "La connexion a été refusée ou annulée."
                                : "Microsoft a refusé la connexion : " + (q.TryGetValue("error_description", out var d) ? Borne(d.ToString()) : Borne(e));
                        }
                    }
                }
                await Repondre(flux, "302 Found", _retourNavigateur, delai.Token);
                Fermer();
            }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or UriFormatException) { }
        }
    }

    private static string Borne(string s) => s.Length > 300 ? s[..300] : s;

    private static async Task Repondre(NetworkStream flux, string statut, string? redirection, CancellationToken ct)
    {
        var entetes = $"HTTP/1.1 {statut}\r\n"
            + (redirection is null ? "" : $"Location: {redirection}\r\n")
            + "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        await flux.WriteAsync(Encoding.ASCII.GetBytes(entetes), ct);
    }

    private void Fermer()
    {
        _arret.Cancel();
        try { _v4.Stop(); } catch (SocketException) { }
        try { _v6?.Stop(); } catch (SocketException) { }
    }

    /// <summary>
    /// Jeton Microsoft Graph et duree de vie, ou null tant que le navigateur n'est pas revenu. Le code ne sert qu'une fois.
    /// </summary>
    public async Task<(string Jeton, DateTime Expiration)?> EchangerAsync(HttpClient client, IEnumerable<string> etendues, CancellationToken ct)
    {
        string code;
        lock (_verrou)
        {
            if (_erreur is not null) throw new EnregistrementEntra.EchecInscription(_erreur);
            if (_code is null)
            {
                if (DateTime.UtcNow > Expiration) throw new EnregistrementEntra.EchecInscription("La connexion Microsoft a expiré. Recommencez.");
                return null;
            }
            code = _code;
            _code = null;
            _erreur = "Ce retour de connexion a déjà été utilisé. Recommencez.";
        }
        using var rep = await client.PostAsync(Autorite + "/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = EnregistrementEntra.ClientOutilGraph,
            ["code"] = code,
            ["redirect_uri"] = UriRetour,
            ["code_verifier"] = _verificateur,
            ["scope"] = Portee(etendues),
        }), ct);
        var json = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct))!;
        if (!rep.IsSuccessStatusCode)
            throw new EnregistrementEntra.EchecInscription("Connexion impossible : " + Borne((string?)json["error_description"] ?? (string?)json["error"] ?? ""));
        return ((string)json["access_token"]!, DateTime.UtcNow.AddSeconds((int?)json["expires_in"] ?? 3600));
    }

    /// <summary>
    /// Page de retour sur le serveur lui-meme : meme nom de boucle locale que la page d'origine (pour retrouver la session),
    /// limite a localhost, 127.0.0.1 ou [::1] : jamais un autre hote tire de l'en-tete Host (pas de redirection ouverte).
    /// </summary>
    public static string PageRetour(HttpRequest r, string chemin)
    {
        var hote = r.Host.Host.ToLowerInvariant() is "127.0.0.1" or "[::1]" ? r.Host.Host : "localhost";
        return $"https://{hote}{(r.Host.Port is int p && p != 443 ? ":" + p : "")}{chemin}";
    }

    public void Dispose() { Fermer(); _arret.Dispose(); }
}
