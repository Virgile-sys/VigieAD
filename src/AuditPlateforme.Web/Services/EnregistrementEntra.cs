using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Inscription automatique de la plateforme dans Entra ID, depuis l'assistant de configuration.
///
/// Deroulement :
///  1. Connexion de l'administrateur par code (device code) aupres de l'application Microsoft officielle
///     "Microsoft Graph Command Line Tools". Le jeton obtenu n'existe qu'en memoire, le temps de l'operation.
///  2. Via Microsoft Graph : creation de l'application (mono-locataire, certificat, groupes affectes uniquement),
///     de son principal de service (affectation requise), d'un groupe de securite contenant l'administrateur,
///     affectation du groupe et consentement administrateur limite a openid/profile/User.Read.
///  3. Retrait des autorisations deleguees accordees a l'outil Microsoft pour cette operation.
///  En cas d'echec, les objets deja crees sont supprimes.
/// </summary>
public sealed class EnregistrementEntra
{
    // Application publique officielle de Microsoft (Connect-MgGraph). Aucun secret n'est necessaire.
    public const string ClientOutilGraph = "14d82eec-204b-4c2f-b7e8-296a70dab67e";
    public const string AppIdGraph = "00000003-0000-0000-c000-000000000000";
    private const string PermissionUserRead = "e1fe6dd8-ba31-4d61-89e7-88639da4683d";
    private static readonly string[] Etendues =
    {
        "Application.ReadWrite.All", "Group.ReadWrite.All",
        "AppRoleAssignment.ReadWrite.All", "DelegatedPermissionGrant.ReadWrite.All", "User.Read",
    };
    private const string Graph = "https://graph.microsoft.com/v1.0";

    private readonly IHttpClientFactory _http;
    private readonly ILogger<EnregistrementEntra> _log;
    private readonly object _verrou = new();
    private Demande? _enCours;

    public EnregistrementEntra(IHttpClientFactory http, ILogger<EnregistrementEntra> log) { _http = http; _log = log; }

    private sealed class Demande
    {
        public required string CodeAppareil { get; init; }   // jamais envoye au navigateur
        public required string CodeUtilisateur { get; init; }
        public required string UrlVerification { get; init; }
        public required DateTime Expiration { get; init; }
        public required string NomOrganisation { get; init; }
        public required List<string> UrisRedirection { get; init; }
        public required string UriDeconnexion { get; init; }
        public string Adresse { get; init; } = "";
    }

    public sealed record EtatDemande(string CodeUtilisateur, string UrlVerification, DateTime Expiration, string NomOrganisation, string Adresse = "");

    public sealed record Resultat(
        string TenantId, string ClientId, string ApplicationObjetId, string ServicePrincipalId, string GroupeId, string GroupeNom,
        string Administrateur, List<string> Avertissements, string RoleAdministrateurId, string RoleLecteurId);

    /// <summary>Definition des deux roles d'application (Lecteur, Administrateur).</summary>
    public static JsonArray DefinitionRoles(string idAdministrateur, string idLecteur) => new(
        new JsonObject
        {
            ["allowedMemberTypes"] = new JsonArray("User"),
            ["displayName"] = "Administrateur",
            ["description"] = "Configure la plateforme d'audit et consulte les résultats.",
            ["id"] = idAdministrateur, ["isEnabled"] = true, ["value"] = RolesPlateforme.ValeurAdministrateur,
        },
        new JsonObject
        {
            ["allowedMemberTypes"] = new JsonArray("User"),
            ["displayName"] = "Lecteur",
            ["description"] = "Consulte les courbes et les anomalies de la plateforme d'audit.",
            ["id"] = idLecteur, ["isEnabled"] = true, ["value"] = RolesPlateforme.ValeurLecteur,
        });

    public sealed class EchecInscription(string message) : Exception(message);

    /// <summary>Etat de la connexion en attente, ou null.</summary>
    public EtatDemande? Etat()
    {
        lock (_verrou)
        {
            if (_enCours is null || _enCours.Expiration < DateTime.UtcNow) { _enCours = null; return null; }
            return new EtatDemande(_enCours.CodeUtilisateur, _enCours.UrlVerification, _enCours.Expiration, _enCours.NomOrganisation, _enCours.Adresse);
        }
    }

    public void Annuler() { lock (_verrou) _enCours = null; }

    // ------------------------------------------------------------------ Connexion par code (partagee)
    public sealed record CodeAppareil(string Code, string CodeUtilisateur, string UrlVerification, DateTime Expiration);

    public static async Task<CodeAppareil> DemanderCodeAsync(HttpClient client, IEnumerable<string> etendues, CancellationToken ct)
    {
        var portee = string.Join(' ', etendues.Select(e => "https://graph.microsoft.com/" + e));
        using var rep = await client.PostAsync("https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = ClientOutilGraph, ["scope"] = portee }), ct);
        var json = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct))!;
        if (!rep.IsSuccessStatusCode)
            throw new EchecInscription("Microsoft a refusé la demande de connexion : " + (string?)json["error_description"]);
        return new CodeAppareil((string)json["device_code"]!, (string)json["user_code"]!, (string)json["verification_uri"]!,
            DateTime.UtcNow.AddSeconds((int)json["expires_in"]! - 10));
    }

    /// <summary>Jeton et duree de vie, ou null tant que la connexion n'est pas terminee.</summary>
    public static async Task<(string Jeton, DateTime Expiration)?> EchangerCodeAsync(HttpClient client, string code, CancellationToken ct)
    {
        using var rep = await client.PostAsync("https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["client_id"] = ClientOutilGraph,
                ["device_code"] = code,
            }), ct);
        var json = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct))!;
        if (!rep.IsSuccessStatusCode)
        {
            var erreur = (string?)json["error"];
            if (erreur is "authorization_pending" or "slow_down") return null;
            throw new EchecInscription(erreur switch
            {
                "authorization_declined" => "La connexion a été refusée.",
                "expired_token" => "Le code a expiré. Recommencez.",
                _ => "Connexion impossible : " + (string?)json["error_description"],
            });
        }
        return ((string)json["access_token"]!, DateTime.UtcNow.AddSeconds((int?)json["expires_in"] ?? 3600));
    }

    // ------------------------------------------------------------------ 1. Connexion par code
    public async Task<EtatDemande> DemarrerAsync(string nomOrganisation, List<string> urisRedirection, string uriDeconnexion, string adresse, CancellationToken ct)
    {
        using var client = _http.CreateClient("entra");
        var portee = string.Join(' ', Etendues.Select(e => "https://graph.microsoft.com/" + e));
        using var rep = await client.PostAsync("https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = ClientOutilGraph, ["scope"] = portee }), ct);
        var json = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct))!;
        if (!rep.IsSuccessStatusCode)
            throw new EchecInscription("Microsoft a refusé la demande de connexion : " + (string?)json["error_description"]);

        var d = new Demande
        {
            CodeAppareil = (string)json["device_code"]!,
            CodeUtilisateur = (string)json["user_code"]!,
            UrlVerification = (string)json["verification_uri"]!,
            Expiration = DateTime.UtcNow.AddSeconds((int)json["expires_in"]! - 10),
            NomOrganisation = nomOrganisation,
            UrisRedirection = urisRedirection,
            UriDeconnexion = uriDeconnexion,
            Adresse = adresse,
        };
        lock (_verrou) _enCours = d;
        return new EtatDemande(d.CodeUtilisateur, d.UrlVerification, d.Expiration, d.NomOrganisation, d.Adresse);
    }

    /// <summary>Renvoie null tant que l'administrateur n'a pas termine sa connexion.</summary>
    public async Task<Resultat?> TerminerAsync(Func<X509Certificate2> fabriquerCertificat, CancellationToken ct)
    {
        Demande d;
        lock (_verrou)
        {
            if (_enCours is null || _enCours.Expiration < DateTime.UtcNow)
                throw new EchecInscription("La demande de connexion a expiré. Recommencez.");
            d = _enCours;
        }

        using var client = _http.CreateClient("entra");
        using var rep = await client.PostAsync("https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["client_id"] = ClientOutilGraph,
                ["device_code"] = d.CodeAppareil,
            }), ct);
        var json = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct))!;
        if (!rep.IsSuccessStatusCode)
        {
            var erreur = (string?)json["error"];
            if (erreur is "authorization_pending" or "slow_down") return null;
            Annuler();
            throw new EchecInscription(erreur switch
            {
                "authorization_declined" => "La connexion a été refusée.",
                "expired_token" => "Le code a expiré. Recommencez.",
                _ => "Connexion impossible : " + (string?)json["error_description"],
            });
        }
        Annuler(); // le code d'appareil ne sert qu'une fois
        var jeton = (string)json["access_token"]!;
        try
        {
            return await CreerAsync(jeton, d, fabriquerCertificat, ct);
        }
        finally
        {
            jeton = ""; // le jeton n'est conserve nulle part
        }
    }

    // ------------------------------------------------------------------ 2. Creation via Microsoft Graph
    private async Task<Resultat> CreerAsync(string jeton, Demande d, Func<X509Certificate2> fabriquerCertificat, CancellationToken ct)
    {
        using var g = _http.CreateClient("entra");
        g.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jeton);
        var avertissements = new List<string>();

        var moi = await Appel(g, HttpMethod.Get, "/me?$select=id,userPrincipalName", null, ct);
        var moiId = (string)moi["id"]!;
        var upn = (string)moi["userPrincipalName"]!;
        var orga = await Appel(g, HttpMethod.Get, "/organization?$select=id", null, ct);
        var tenantId = (string)orga["value"]![0]!["id"]!;
        var spGraph = await Appel(g, HttpMethod.Get, $"/servicePrincipals?$filter=appId eq '{AppIdGraph}'&$select=id", null, ct);
        var spGraphId = (string)spGraph["value"]![0]!["id"]!;

        string? appObjetId = null, groupeId = null, groupeLecteursId = null;
        var roleAdmin = Guid.NewGuid().ToString();
        var roleLecteur = Guid.NewGuid().ToString();
        try
        {
            // Seule la partie publique du certificat est envoyee a Entra ID.
            var certificat = fabriquerCertificat();
            var suffixe = Convert.ToHexString(RandomNumberGenerator.GetBytes(3)).ToLowerInvariant();

            // Application : mono-locataire, flux implicite desactive, certificat uniquement, groupes affectes uniquement.
            var app = await Appel(g, HttpMethod.Post, "/applications", new JsonObject
            {
                ["displayName"] = $"Plateforme d'audit - {d.NomOrganisation}",
                ["signInAudience"] = "AzureADMyOrg",
                ["groupMembershipClaims"] = "None",
                ["appRoles"] = DefinitionRoles(roleAdmin, roleLecteur),
                ["isFallbackPublicClient"] = false,
                ["notes"] = "Créée automatiquement par l'assistant de la plateforme d'audit. Authentification par certificat uniquement.",
                ["web"] = new JsonObject
                {
                    ["redirectUris"] = new JsonArray(d.UrisRedirection.Select(u => (JsonNode)JsonValue.Create(u)!).ToArray()),
                    ["logoutUrl"] = d.UriDeconnexion,
                    ["implicitGrantSettings"] = new JsonObject { ["enableIdTokenIssuance"] = false, ["enableAccessTokenIssuance"] = false },
                },
                ["requiredResourceAccess"] = new JsonArray(new JsonObject
                {
                    ["resourceAppId"] = AppIdGraph,
                    ["resourceAccess"] = new JsonArray(new JsonObject { ["id"] = PermissionUserRead, ["type"] = "Scope" }),
                }),
                ["keyCredentials"] = new JsonArray(new JsonObject
                {
                    ["type"] = "AsymmetricX509Cert",
                    ["usage"] = "Verify",
                    ["key"] = Convert.ToBase64String(certificat.Export(X509ContentType.Cert)),
                    ["displayName"] = certificat.Subject,
                }),
            }, ct);
            appObjetId = (string)app["id"]!;
            var clientId = (string)app["appId"]!;

            // Principal de service : seuls les utilisateurs/groupes affectes peuvent se connecter.
            var sp = await AppelAvecRepetition(g, HttpMethod.Post, "/servicePrincipals", new JsonObject
            {
                ["appId"] = clientId,
                ["appRoleAssignmentRequired"] = true,
                ["tags"] = new JsonArray("WindowsAzureActiveDirectoryIntegratedApp"),
            }, ct);
            var spId = (string)sp["id"]!;

            // Deux groupes : administrateurs (l'administrateur connecte en est proprietaire et membre) et lecteurs (vide).
            const string nomGroupe = "Plateforme d'audit - Administrateurs";
            var groupe = await Appel(g, HttpMethod.Post, "/groups", new JsonObject
            {
                ["displayName"] = nomGroupe,
                ["description"] = "Rôle Administrateur de la plateforme d'audit.",
                ["mailEnabled"] = false,
                ["mailNickname"] = "plateforme-audit-admin-" + suffixe,
                ["securityEnabled"] = true,
                ["owners@odata.bind"] = new JsonArray($"https://graph.microsoft.com/v1.0/users/{moiId}"),
                ["members@odata.bind"] = new JsonArray($"https://graph.microsoft.com/v1.0/users/{moiId}"),
            }, ct);
            groupeId = (string)groupe["id"]!;
            var lecteurs = await Appel(g, HttpMethod.Post, "/groups", new JsonObject
            {
                ["displayName"] = "Plateforme d'audit - Lecteurs",
                ["description"] = "Rôle Lecteur de la plateforme d'audit (consultation uniquement).",
                ["mailEnabled"] = false,
                ["mailNickname"] = "plateforme-audit-lecteurs-" + suffixe,
                ["securityEnabled"] = true,
                ["owners@odata.bind"] = new JsonArray($"https://graph.microsoft.com/v1.0/users/{moiId}"),
            }, ct);
            groupeLecteursId = (string)lecteurs["id"]!;

            foreach (var (principal, role) in new[] { (groupeId, roleAdmin), (groupeLecteursId, roleLecteur) })
                await AppelAvecRepetition(g, HttpMethod.Post, $"/servicePrincipals/{spId}/appRoleAssignedTo", new JsonObject
                {
                    ["principalId"] = principal,
                    ["resourceId"] = spId,
                    ["appRoleId"] = role,
                }, ct);

            // Consentement administrateur limite a la connexion : aucun acces aux donnees Microsoft 365.
            await AppelAvecRepetition(g, HttpMethod.Post, "/oauth2PermissionGrants", new JsonObject
            {
                ["clientId"] = spId,
                ["consentType"] = "AllPrincipals",
                ["resourceId"] = spGraphId,
                ["scope"] = "openid profile User.Read",
            }, ct);

            // 3. Retrait des droits accordes a l'outil Microsoft pour cette operation.
            try { await RetirerDroitsOutilAsync(g, moiId, spGraphId, Etendues, avertissements, ct); }
            catch (Exception e)
            {
                _log.LogWarning(e, "Retrait des droits de l'outil Graph impossible");
                avertissements.Add("Les droits temporaires accordés à « Microsoft Graph Command Line Tools » n'ont pas pu être retirés automatiquement : retirez-les dans Entra ID > Applications d'entreprise > Microsoft Graph Command Line Tools > Autorisations.");
            }

            return new Resultat(tenantId, clientId, appObjetId, spId, groupeId, nomGroupe, upn, avertissements, roleAdmin, roleLecteur);
        }
        catch
        {
            // Retour arriere : ne rien laisser a moitie cree dans l'annuaire.
            if (groupeLecteursId is not null) await Silencieux(() => Appel(g, HttpMethod.Delete, $"/groups/{groupeLecteursId}", null, CancellationToken.None));
            if (groupeId is not null) await Silencieux(() => Appel(g, HttpMethod.Delete, $"/groups/{groupeId}", null, CancellationToken.None));
            if (appObjetId is not null) await Silencieux(() => Appel(g, HttpMethod.Delete, $"/applications/{appObjetId}", null, CancellationToken.None));
            throw;
        }
    }

    public static async Task RetirerDroitsOutilAsync(HttpClient g, string moiId, string spGraphId, string[] etendues, List<string> avertissements, CancellationToken ct)
    {
        var spOutil = await Appel(g, HttpMethod.Get, $"/servicePrincipals?$filter=appId eq '{ClientOutilGraph}'&$select=id", null, ct);
        var spOutilId = (string?)spOutil["value"]?[0]?["id"];
        if (spOutilId is null) return;
        var octrois = await Appel(g, HttpMethod.Get,
            $"/oauth2PermissionGrants?$filter=clientId eq '{spOutilId}' and resourceId eq '{spGraphId}'", null, ct);
        var nos = new HashSet<string>(etendues.Where(e => e != "User.Read"), StringComparer.OrdinalIgnoreCase);
        foreach (var o in octrois["value"]!.AsArray())
        {
            var id = (string)o!["id"]!;
            var type = (string)o["consentType"]!;
            var principal = (string?)o["principalId"];
            var portees = ((string?)o["scope"] ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
            if (!portees.Any(nos.Contains)) continue;
            if (type == "AllPrincipals")
            {
                avertissements.Add("Le consentement a été accordé pour toute l'organisation à « Microsoft Graph Command Line Tools ». Vérifiez dans Entra ID > Applications d'entreprise > Microsoft Graph Command Line Tools > Autorisations si ces droits étaient voulus.");
                continue;
            }
            if (principal != moiId) continue;
            var restantes = portees.Where(p => !nos.Contains(p)).ToList();
            if (restantes.Count == 0 || restantes.All(p => p is "openid" or "profile" or "offline_access" or "User.Read"))
                await Appel(g, HttpMethod.Delete, $"/oauth2PermissionGrants/{id}", null, ct);
            else
                await Appel(g, HttpMethod.Patch, $"/oauth2PermissionGrants/{id}", new JsonObject { ["scope"] = string.Join(' ', restantes) }, ct);
        }
    }

    // ------------------------------------------------------------------ Outils HTTP
    public static async Task<JsonNode> Appel(HttpClient g, HttpMethod methode, string chemin, JsonObject? corps, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(methode, Graph + chemin);
        if (corps is not null) req.Content = new StringContent(corps.ToJsonString(), Encoding.UTF8, "application/json");
        using var rep = await g.SendAsync(req, ct);
        var texte = await rep.Content.ReadAsStringAsync(ct);
        if (!rep.IsSuccessStatusCode)
        {
            string message;
            try { message = (string?)JsonNode.Parse(texte)?["error"]?["message"] ?? texte; } catch (JsonException) { message = texte; }
            if (rep.StatusCode == HttpStatusCode.Forbidden)
                message = "droits insuffisants (" + message + "). Utilisez un compte Administrateur général ou Administrateur d'application cloud.";
            throw new EchecGraph(rep.StatusCode, $"{methode} {chemin.Split('?')[0]} : {message}");
        }
        return string.IsNullOrWhiteSpace(texte) ? new JsonObject() : JsonNode.Parse(texte)!;
    }

    /// <summary>Les objets fraichement crees mettent quelques secondes a se repliquer dans l'annuaire.</summary>
    public static async Task<JsonNode> AppelAvecRepetition(HttpClient g, HttpMethod m, string chemin, JsonObject corps, CancellationToken ct)
    {
        for (var essai = 1; ; essai++)
        {
            try { return await Appel(g, m, chemin, JsonNode.Parse(corps.ToJsonString())!.AsObject(), ct); }
            catch (EchecGraph e) when (essai < 6 && e.Statut is HttpStatusCode.NotFound or HttpStatusCode.BadRequest)
            {
                await Task.Delay(TimeSpan.FromSeconds(3 * essai), ct);
            }
        }
    }

    private static async Task Silencieux(Func<Task> action) { try { await action(); } catch { /* retour arriere au mieux */ } }

    public sealed class EchecGraph(HttpStatusCode statut, string message) : Exception(message)
    {
        public HttpStatusCode Statut { get; } = statut;
    }
}
