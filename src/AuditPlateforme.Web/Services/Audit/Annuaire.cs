using System.DirectoryServices.Protocols;
using System.Net;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>Connexion LDAP commune au test d'acces et a la collecte : authentifiee, signee et chiffree.</summary>
public static class Annuaire
{
    public static NetworkCredential Identifiants(CompteService compte, string motDePasse)
    {
        if (compte.Identifiant.Contains('\\'))
        {
            var p = compte.Identifiant.Split('\\', 2);
            return new NetworkCredential(p[1], motDePasse, p[0]);
        }
        return new NetworkCredential(compte.Identifiant, motDePasse);
    }

    public static LdapConnection Ouvrir(string controleur, NetworkCredential cred, TimeSpan delai)
    {
        var cx = new LdapConnection(new LdapDirectoryIdentifier(controleur, 389), cred, AuthType.Negotiate);
        cx.SessionOptions.ProtocolVersion = 3;
        cx.SessionOptions.Signing = true;
        cx.SessionOptions.Sealing = true;
        cx.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        cx.Timeout = delai;
        cx.Bind();
        return cx;
    }

    /// <summary>
    /// Nom complet du controleur : un nom court (DC1) est complete par le domaine (DC1.contoso.local).
    /// Indispensable pour un domaine approuve : le DNS du serveur ne connait que son propre suffixe,
    /// et Kerberos exige le nom complet du controleur.
    /// </summary>
    public static string NomControleur(DomaineAD d)
        => d.ControleurDomaine.Contains('.') ? d.ControleurDomaine : $"{d.ControleurDomaine}.{d.Nom}";

    /// <summary>Port TCP ouvert ? (delai court, sans rien envoyer)</summary>
    public static bool PortOuvert(IPAddress ip, int port, TimeSpan delai)
    {
        try
        {
            using var s = new System.Net.Sockets.Socket(ip.AddressFamily, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
            return s.ConnectAsync(ip, port).Wait(delai) && s.Connected;
        }
        catch (Exception e) when (e is System.Net.Sockets.SocketException or AggregateException) { return false; }
    }

    /// <summary>
    /// Diagnostic reseau avant la connexion LDAP : DNS, puis port 389, puis port 88 (Kerberos).
    /// Renvoie un message d'erreur precis, ou null si le controleur est joignable (Kerberos indique si le 88 repond).
    /// </summary>
    public static (string? Erreur, bool Kerberos) Diagnostiquer(string hote)
    {
        IPAddress[] ips;
        try { ips = Dns.GetHostAddresses(hote).Where(i => i.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).ToArray(); }
        catch (System.Net.Sockets.SocketException) { ips = []; }
        if (ips.Length == 0)
            return ($"DNS : le nom « {hote} » est introuvable depuis ce serveur. Saisissez le nom complet du contrôleur et vérifiez que le DNS du serveur sait résoudre ce domaine (redirecteur conditionnel ou zone secondaire).", false);
        var ip = ips[0];
        if (!PortOuvert(ip, 389, TimeSpan.FromSeconds(5)))
            return ($"Réseau : « {hote} » ({ip}) est trouvé dans le DNS, mais le port TCP 389 (LDAP) ne répond pas. Ouvrez le flux depuis ce serveur vers {ip} en TCP 389.", false);
        return (null, PortOuvert(ip, 88, TimeSpan.FromSeconds(5)));
    }

    public static string NomDistinctif(string domaine) => string.Join(",", domaine.Split('.').Select(p => "DC=" + p));

    /// <summary>Recherche paginee (500 par page) : aucune limite de taille cote serveur.</summary>
    public static IEnumerable<SearchResultEntry> Chercher(LdapConnection cx, string baseDn, string filtre, string[] attributs, CancellationToken ct)
    {
        var page = new PageResultRequestControl(500);
        var req = new SearchRequest(baseDn, filtre, SearchScope.Subtree, attributs);
        req.Controls.Add(page);
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var rep = (SearchResponse)cx.SendRequest(req);
            foreach (SearchResultEntry e in rep.Entries) yield return e;
            var suite = rep.Controls.OfType<PageResultResponseControl>().FirstOrDefault();
            if (suite is null || suite.Cookie.Length == 0) yield break;
            page.Cookie = suite.Cookie;
        }
    }

    public static string? Texte(SearchResultEntry e, string attr)
        => e.Attributes.Contains(attr) && e.Attributes[attr].Count > 0 ? e.Attributes[attr][0]?.ToString() : null;

    public static long Entier(SearchResultEntry e, string attr)
        => long.TryParse(Texte(e, attr), out var v) ? v : 0;

    /// <summary>RID (dernier sous-autorite) de l'objectSid binaire ; -1 si absent ou illisible.</summary>
    public static long Rid(SearchResultEntry e)
    {
        if (!e.Attributes.Contains("objectSid") || e.Attributes["objectSid"].Count == 0) return -1;
        var v = e.Attributes["objectSid"].GetValues(typeof(byte[]));
        if (v.Length == 0 || v[0] is not byte[] b || b.Length < 12 || b.Length != 8 + 4 * b[1]) return -1;
        return BitConverter.ToUInt32(b, b.Length - 4); // little-endian, comme dans le SID binaire
    }

    public static bool Present(SearchResultEntry e, string attr)
        => e.Attributes.Contains(attr) && e.Attributes[attr].Count > 0;

    /// <summary>Date AD (FILETIME). 0 et "jamais" (max) donnent null.</summary>
    public static DateTime? Date(SearchResultEntry e, string attr)
    {
        var v = Entier(e, attr);
        if (v <= 0 || v >= DateTime.MaxValue.ToFileTimeUtc()) return null;
        try { return DateTime.FromFileTimeUtc(v); } catch (ArgumentOutOfRangeException) { return null; }
    }

    /// <summary>Date au format GeneralizedTime (ex. whenCreated : 20241231235959.0Z).</summary>
    public static DateTime? DateGeneralisee(SearchResultEntry e, string attr)
    {
        var t = Texte(e, attr);
        if (t is null || t.Length < 14) return null;
        return DateTime.TryParseExact(t[..14], "yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d) ? d : null;
    }
}
