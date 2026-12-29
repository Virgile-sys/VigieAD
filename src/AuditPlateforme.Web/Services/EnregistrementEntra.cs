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
///  1. Connexion de l'administrateur par le navigateur du serveur (code d'autorisation + PKCE, voir RetourLocalMicrosoft)
///     aupres de l'application Microsoft officielle "Microsoft Graph Command Line Tools". Le jeton n'existe qu'en memoire.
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
        public required RetourLocalMicrosoft Retour { get; init; }
        public required string NomOrganisation { get; init; }
        public required List<string> UrisRedirection { get; init; }
        public required string UriDeconnexion { get; init; }
        public string Adresse { get; init; } = "";
    }

    /// <summary>Connexion en cours : Recu = Microsoft a renvoye le navigateur, il reste a terminer.</summary>
    public sealed record EtatDemande(string UrlAutorisation, DateTime Expiration, string NomOrganisation, bool Recu, string Adresse = "");

    public sealed record Resultat(
        string TenantId, string ClientId, string ApplicationObjetId, string ServicePrincipalId, string GroupeId, string GroupeNom,
        string Administrateur, List<string> Avertissements, string RoleAdministrateurId, string RoleLecteurId);

    /// <summary>Definition des deux roles d'application (Lecteur, Administrateur).</summary>
    public static JsonArray DefinitionRoles(string idAdministrateur, string idLecteur) => new(
        new JsonObject
        {
            ["allowedMemberTypes"] = new JsonArray("User"),
            ["displayName"] = "Administrateur",
            ["description"] = Traducteur.Serveur("Configure la plateforme d'audit et consulte les résultats."),
            ["id"] = idAdministrateur, ["isEnabled"] = true, ["value"] = RolesPlateforme.ValeurAdministrateur,
        },
        new JsonObject
        {
            ["allowedMemberTypes"] = new JsonArray("User"),
            ["displayName"] = "Lecteur",
            ["description"] = Traducteur.Serveur("Consulte les courbes et les anomalies de la plateforme d'audit."),
            ["id"] = idLecteur, ["isEnabled"] = true, ["value"] = RolesPlateforme.ValeurLecteur,
        });

    public sealed class EchecInscription(string message) : Exception(message);

    /// <summary>Etat de la connexion en attente, ou null.</summary>
    public EtatDemande? Etat()
    {
        lock (_verrou)
        {
            if (_enCours is null) return null;
            if (_enCours.Retour.Expiration < DateTime.UtcNow) { _enCours.Retour.Dispose(); _enCours = null; return null; }
            return new EtatDemande(_enCours.Retour.UrlAutorisation, _enCours.Retour.Expiration, _enCours.NomOrganisation, _enCours.Retour.Recu, _enCours.Adresse);
        }
    }

    public void Annuler() { lock (_verrou) { _enCours?.Retour.Dispose(); _enCours = null; } }

    // ------------------------------------------------------------------ 1. Connexion Microsoft par le navigateur du serveur
    /// <summary>Prepare la connexion ; le navigateur est ensuite envoye vers l'URL d'autorisation renvoyee.</summary>
    public EtatDemande Demarrer(string nomOrganisation, List<string> urisRedirection, string uriDeconnexion, string adresse, string pageRetour)
    {
        var d = new Demande
        {
            Retour = new RetourLocalMicrosoft(Etendues, pageRetour),
            NomOrganisation = nomOrganisation,
            UrisRedirection = urisRedirection,
            UriDeconnexion = uriDeconnexion,
            Adresse = adresse,
        };
        lock (_verrou) { _enCours?.Retour.Dispose(); _enCours = d; }
        return new EtatDemande(d.Retour.UrlAutorisation, d.Retour.Expiration, d.NomOrganisation, false, d.Adresse);
    }

    /// <summary>Renvoie null tant que Microsoft n'a pas renvoye le navigateur de l'administrateur.</summary>
    public async Task<Resultat?> TerminerAsync(Func<X509Certificate2> fabriquerCertificat, CancellationToken ct)
    {
        Demande d;
        lock (_verrou)
        {
            if (_enCours is null || _enCours.Retour.Expiration < DateTime.UtcNow)
                throw new EchecInscription("La connexion Microsoft a expiré. Recommencez.");
            d = _enCours;
        }
        using var client = _http.CreateClient("entra");
        (string Jeton, DateTime Expiration)? r;
        try { r = await d.Retour.EchangerAsync(client, Etendues, ct); }
        catch { Annuler(); throw; }
        if (r is null) return null;
        Annuler(); // le retour ne sert qu'une fois
        var jeton = r.Value.Jeton;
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
                ["notes"] = Traducteur.Serveur("Créée automatiquement par l'assistant de la plateforme d'audit. Authentification par certificat uniquement."),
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
                ["description"] = Traducteur.Serveur("Rôle Administrateur de la plateforme d'audit."),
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
                ["description"] = Traducteur.Serveur("Rôle Lecteur de la plateforme d'audit (consultation uniquement)."),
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
                _log.LogWarning(e, Traducteur.Log("Retrait des droits de l'outil Graph impossible"));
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
