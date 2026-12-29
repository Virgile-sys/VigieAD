using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AuditPlateforme.Web.Data;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Envoi des mails de la plateforme.
/// Mode Microsoft 365 (recommande) : Microsoft Graph avec le certificat de l'application, aucun mot de passe stocke ;
/// le droit d'envoi est limite a la seule boite expeditrice par une etendue Exchange (RBAC for Applications).
/// Mode SMTP : pour un relais interne ou un fournisseur tiers, TLS toujours exige.
/// </summary>
public sealed class EnvoiMail
{
    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly CertificatClient _certificat;
    private readonly IHttpClientFactory _http;

    public EnvoiMail(BaseDonnees db, ProtecteurSecrets secrets, CertificatClient certificat, IHttpClientFactory http)
    { _db = db; _secrets = secrets; _certificat = certificat; _http = http; }

    public sealed class EchecEnvoi(string message) : Exception(message);
    public sealed record PieceJointe(string Nom, string TypeContenu, byte[] Contenu);
    /// <summary>Taille maximale des pieces jointes : une requete Graph sendMail est limitee a 4 Mo (base64 compris).</summary>
    public const int TailleMaxPieces = 2_800_000;

    public async Task EnvoyerAsync(IReadOnlyList<string> destinataires, string sujet, string texte, CancellationToken ct,
        IReadOnlyList<PieceJointe>? pieces = null)
    {
        var m = _db.LireMessagerie();
        if (!Valider.Courriel(m.Expediteur)) throw new EchecEnvoi("Aucune adresse d'expéditeur enregistrée.");
        pieces ??= Array.Empty<PieceJointe>();
        if (pieces.Sum(p => p.Contenu.Length) > TailleMaxPieces) throw new EchecEnvoi("Pièces jointes trop volumineuses.");
        if (m.Mode == ModesEnvoi.Microsoft365) await ViaGraphAsync(m, destinataires, sujet, texte, pieces, ct);
        else await ViaSmtpAsync(m, destinataires, sujet, texte, pieces, ct);
    }

    // ---------- Microsoft 365 / Graph

    private async Task<string> JetonAsync(CancellationToken ct)
    {
        var p = _db.LireParametres();
        using var cert = _certificat.Lire(p.EntraCertificatProtege)
            ?? throw new EchecEnvoi("Le mode Microsoft 365 utilise le certificat de l'application : refaites l'inscription automatique (Paramètres) ou utilisez le mode SMTP.");
        var corps = new Dictionary<string, string>
        {
            ["client_id"] = p.EntraClientId,
            ["scope"] = "https://graph.microsoft.com/.default",
            ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = CertificatClient.CreerAssertion(cert, p.EntraTenantId, p.EntraClientId),
        };
        var client = _http.CreateClient("entra");
        using var rep = await client.PostAsync($"https://login.microsoftonline.com/{p.EntraTenantId}/oauth2/v2.0/token",
            new FormUrlEncodedContent(corps), ct);
        var json = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct));
        if (!rep.IsSuccessStatusCode)
            throw new EchecEnvoi("Microsoft a refusé l'authentification de l'application : " + Court((string?)json?["error_description"]));
        return (string)json!["access_token"]!;
    }

    /// <summary>Id d'objet du service principal, lu dans le jeton (claim oid) si la base ne le connait pas.</summary>
    public async Task<string?> IdServicePrincipalAsync(CancellationToken ct)
    {
        var p = _db.LireParametres();
        if (Valider.Guid(p.EntraServicePrincipalId)) return p.EntraServicePrincipalId;
        try
        {
            var jeton = await JetonAsync(ct);
            var charge = jeton.Split('.')[1].Replace('-', '+').Replace('_', '/');
            charge = charge.PadRight(charge.Length + (4 - charge.Length % 4) % 4, '=');
            var oid = (string?)JsonNode.Parse(Convert.FromBase64String(charge))?["oid"];
            if (!Valider.Guid(oid)) return null;
            p.EntraServicePrincipalId = oid;
            _db.EnregistrerParametres(p);
            return oid;
        }
        catch { return null; }
    }

    private async Task ViaGraphAsync(Messagerie m, IReadOnlyList<string> destinataires, string sujet, string texte, IReadOnlyList<PieceJointe> pieces, CancellationToken ct)
    {
        var jeton = await JetonAsync(ct);
        var message = new JsonObject
        {
            ["message"] = new JsonObject
            {
                ["subject"] = sujet,
                ["body"] = new JsonObject { ["contentType"] = "Text", ["content"] = texte },
                ["toRecipients"] = new JsonArray(destinataires.Select(d => (JsonNode)new JsonObject
                    { ["emailAddress"] = new JsonObject { ["address"] = d } }).ToArray()),
                ["attachments"] = new JsonArray(pieces.Select(p => (JsonNode)new JsonObject
                {
                    ["@odata.type"] = "#microsoft.graph.fileAttachment",
                    ["name"] = p.Nom, ["contentType"] = p.TypeContenu, ["contentBytes"] = Convert.ToBase64String(p.Contenu),
                }).ToArray()),
            },
            ["saveToSentItems"] = false,
        };
        var client = _http.CreateClient("entra");
        using var req = new HttpRequestMessage(HttpMethod.Post,
            $"https://graph.microsoft.com/v1.0/users/{Uri.EscapeDataString(m.Expediteur)}/sendMail")
        { Content = new StringContent(message.ToJsonString(), Encoding.UTF8, "application/json") };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jeton);
        using var rep = await client.SendAsync(req, ct);
        if (rep.IsSuccessStatusCode) return;

        string? detail = null, code = null;
        try { var err = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct))?["error"]; detail = (string?)err?["message"]; code = (string?)err?["code"]; } catch (JsonException) { }
        // Reponse exacte de Microsoft + identifiant de requete : distingue droit absent, cache Exchange et jeton refuse, et sert au support Microsoft.
        var idRequete = rep.Headers.TryGetValues("request-id", out var ids) ? ids.FirstOrDefault() : null;
        var reponse = $"{(int)rep.StatusCode} {code ?? rep.StatusCode.ToString()} : « {Court(detail)} »" + (idRequete is null ? "" : $", request-id {idRequete}");
        throw rep.StatusCode switch
        {
            HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized => new EchecEnvoi(
                $"L'application n'a pas le droit d'envoyer depuis « {m.Expediteur} » (réponse de Microsoft : {reponse}). Vérifiez avec la dernière commande de la méthode 2 (Test-ServicePrincipalAuthorization, sans délai de cache) : si InScope n'est pas True, exécutez les commandes de la méthode 2, qui créent aussi le principal de service dans Exchange. Sinon, attendez la fin du cache Microsoft (jusqu'à 2 heures)."),
            HttpStatusCode.NotFound => new EchecEnvoi($"Boîte aux lettres « {m.Expediteur} » introuvable dans Microsoft 365."),
            _ => new EchecEnvoi($"Microsoft Graph a refusé l'envoi ({(int)rep.StatusCode}) : « {Court(detail)} »"),
        };
    }

    // ---------- SMTP

    private async Task ViaSmtpAsync(Messagerie m, IReadOnlyList<string> destinataires, string sujet, string texte, IReadOnlyList<PieceJointe> pieces, CancellationToken ct)
    {
        var msg = new MimeMessage();
        msg.From.Add(MailboxAddress.Parse(m.Expediteur));
        foreach (var d in destinataires) msg.To.Add(MailboxAddress.Parse(d));
        msg.Subject = sujet;
        var corps = new BodyBuilder { TextBody = texte };
        foreach (var p in pieces) corps.Attachments.Add(p.Nom, p.Contenu, ContentType.Parse(p.TypeContenu));
        msg.Body = corps.ToMessageBody();

        // Etape 1 : resolution DNS puis connexion TCP. Un nom comme smtp.office365.com renvoie une adresse IP differente a chaque
        // resolution (repartition de charge) : toutes les adresses sont essayees, la premiere qui repond sert a l'envoi.
        IPAddress[] adresses;
        try { adresses = await Dns.GetHostAddressesAsync(m.ServeurSmtp, ct); }
        catch (System.Net.Sockets.SocketException) { throw new EchecEnvoi($"DNS : le nom « {m.ServeurSmtp} » est introuvable depuis ce serveur."); }
        var candidates = adresses.OrderBy(x => x.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 0 : 1).Take(8).ToList();
        System.Net.Sockets.Socket? socket = null;
        var essayees = new List<string>();
        foreach (var ip in candidates)
        {
            essayees.Add(ip.ToString());
            var s = new System.Net.Sockets.Socket(ip.AddressFamily, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
            try
            {
                using var delaiTcp = CancellationTokenSource.CreateLinkedTokenSource(ct);
                delaiTcp.CancelAfter(TimeSpan.FromSeconds(5));
                await s.ConnectAsync(ip, m.Port, delaiTcp.Token);
                socket = s;
                break;
            }
            catch (Exception e) when (e is System.Net.Sockets.SocketException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                s.Dispose();
            }
        }
        if (socket is null)
            throw new EchecEnvoi($"Réseau : le port TCP {m.Port} de « {m.ServeurSmtp} » ne répond sur aucune de ses adresses ({string.Join(", ", essayees)}). "
                + (essayees.Count > 1 ? "Ce nom renvoie plusieurs adresses IP qui changent d'une fois sur l'autre : le pare-feu doit autoriser le nom DNS ou toutes les plages d'adresses du service, pas une seule IP." : "Vérifiez le pare-feu ou le proxy."));
        using var possession = socket;

        using var smtp = new SmtpClient { Timeout = 30_000 };
        if (m.RevocationTolerante)
        {
            // Pas de recuperation CRL/OCSP en ligne (le port 80 bloque sans reponse consommerait tout le delai) :
            // la chaine, la date et le nom restent verifies par le systeme ; le cache local de revocation est consulte.
            smtp.CheckCertificateRevocation = false;
            smtp.ServerCertificateValidationCallback = RevocationCacheSeulement;
        }
        string etape = "connexion chiffrée (STARTTLS/TLS)";
        try
        {
            var securite = m.Port == 465 ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls;
            // Socket deja connectee a l'adresse qui repond ; le nom reste utilise pour la verification du certificat.
            await smtp.ConnectAsync(socket, m.ServeurSmtp, m.Port, securite, ct);
            var mdp = _secrets.Lire(m.MotDePasseProtege);
            if (!string.IsNullOrEmpty(m.Identifiant) && mdp is not null)
            {
                etape = "authentification";
                await smtp.AuthenticateAsync(m.Identifiant, mdp, ct);
            }
            etape = "envoi du message";
            await smtp.SendAsync(msg, ct);
            etape = "déconnexion";
            await smtp.DisconnectAsync(true, ct);
        }
        catch (TimeoutException)
        {
            throw new EchecEnvoi(etape.StartsWith("connexion")
                ? $"Délai dépassé pendant la {etape} avec « {m.ServeurSmtp} » : le port répond mais la négociation n'aboutit pas." + (m.RevocationTolerante ? " Vérifiez qu'aucun équipement (proxy, inspection TLS) n'intercepte le flux."
                    : " Si le serveur n'a pas accès en HTTP aux listes de révocation (CRL/OCSP), activez « Tolérer une révocation injoignable » ci-dessous.")
                : $"Délai dépassé pendant l'étape « {etape} » avec « {m.ServeurSmtp} ».");
        }
        catch (OperationCanceledException)
        {
            throw new EchecEnvoi($"Délai dépassé pendant l'étape « {etape} » avec « {m.ServeurSmtp} ».");
        }
        catch (AuthenticationException e) when (ModesEnvoi.SmtpMicrosoft(m.ServeurSmtp) || e.Message.Contains("5.7.139", StringComparison.Ordinal)
            || e.Message.Contains("basic authentication is disabled", StringComparison.OrdinalIgnoreCase) || e.Message.Contains("SmtpClientAuthentication is disabled", StringComparison.OrdinalIgnoreCase))
        {
            throw new EchecEnvoi(ModesEnvoi.MessageSmtpMicrosoft + $" Réponse de « {m.ServeurSmtp} » : « {Court(e.Message)} ».");
        }
        catch (AuthenticationException e)
        {
            throw new EchecEnvoi($"Authentification refusée par « {m.ServeurSmtp} » : « {Court(e.Message)} ». Pour Microsoft 365, l'authentification SMTP doit être autorisée sur la boîte (SMTP AUTH) ; le mode Microsoft 365 (Graph) est recommandé.");
        }
        catch (SslHandshakeException e)
        {
            throw new EchecEnvoi($"Certificat TLS de « {m.ServeurSmtp} » refusé : « {Court(e.Message)} »");
        }
        catch (Exception e) when (e is not EchecEnvoi && e is MailKit.CommandException or MailKit.ProtocolException or IOException)
        {
            throw new EchecEnvoi($"Échec à l'étape « {etape} » : « {Court(e.Message)} »");
        }
    }

    /// <summary>
    /// Mode « revocation injoignable toleree » : la recuperation en ligne est coupee (CheckCertificateRevocation = false), le systeme
    /// verifie donc nom, chaine approuvee et dates. On reconstruit ensuite la chaine en consultant le seul cache local de revocation :
    /// un certificat connu comme REVOQUE reste refuse, une revocation simplement inconnue est toleree.
    /// </summary>
    internal static bool RevocationCacheSeulement(object expediteur, System.Security.Cryptography.X509Certificates.X509Certificate? certificat,
        System.Security.Cryptography.X509Certificates.X509Chain? chaine, System.Net.Security.SslPolicyErrors erreurs)
    {
        if (!RevocationInjoignableToleree(expediteur, certificat, chaine, erreurs) || certificat is null) return false;
        using var c2 = new System.Security.Cryptography.X509Certificates.X509Certificate2(certificat);
        using var hors = new System.Security.Cryptography.X509Certificates.X509Chain();
        hors.ChainPolicy.RevocationMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.Offline;
        hors.ChainPolicy.RevocationFlag = System.Security.Cryptography.X509Certificates.X509RevocationFlag.EntireChain;
        if (chaine is not null) foreach (var e in chaine.ChainElements) hors.ChainPolicy.ExtraStore.Add(e.Certificate);
        hors.Build(c2);
        const System.Security.Cryptography.X509Certificates.X509ChainStatusFlags Toleres =
            System.Security.Cryptography.X509Certificates.X509ChainStatusFlags.RevocationStatusUnknown
            | System.Security.Cryptography.X509Certificates.X509ChainStatusFlags.OfflineRevocation;
        return hors.ChainStatus.All(x => (x.Status & ~Toleres) == 0);
    }

    /// <summary>
    /// Validation TLS identique a la normale, sauf un cas : la revocation n'a pas pu etre verifiee (serveur CRL/OCSP injoignable).
    /// Nom incorrect, certificat absent, chaine non approuvee, expiree ou certificat REVOQUE : toujours refuse.
    /// </summary>
    internal static bool RevocationInjoignableToleree(object expediteur, System.Security.Cryptography.X509Certificates.X509Certificate? certificat,
        System.Security.Cryptography.X509Certificates.X509Chain? chaine, System.Net.Security.SslPolicyErrors erreurs)
    {
        if (erreurs == System.Net.Security.SslPolicyErrors.None) return true;
        if (erreurs != System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors || chaine is null) return false;
        const System.Security.Cryptography.X509Certificates.X509ChainStatusFlags Toleres =
            System.Security.Cryptography.X509Certificates.X509ChainStatusFlags.RevocationStatusUnknown
            | System.Security.Cryptography.X509Certificates.X509ChainStatusFlags.OfflineRevocation;
        var statuts = chaine.ChainStatus.Select(s => s.Status)
            .Concat(chaine.ChainElements.SelectMany(e => e.ChainElementStatus.Select(s => s.Status))).ToList();
        return statuts.Count > 0 && statuts.All(s => s == System.Security.Cryptography.X509Certificates.X509ChainStatusFlags.NoError || (s & ~Toleres) == 0);
    }

    private static string Court(string? s) => s is null ? "(sans détail)" : s.Split('\n')[0].Trim()[..Math.Min(300, s.Split('\n')[0].Trim().Length)];
}
