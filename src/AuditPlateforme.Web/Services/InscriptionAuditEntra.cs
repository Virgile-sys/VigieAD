using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using static AuditPlateforme.Web.Services.EnregistrementEntra;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Cree l'application d'audit Entra ID, distincte de l'application de connexion : lecture seule, authentification par
/// certificat, droits applicatifs strictement necessaires. Meme parcours que l'inscription : connexion Microsoft par le
/// navigateur du serveur, droits temporaires de l'outil Microsoft retires a la fin, retour arriere en cas d'echec.
/// </summary>
public sealed class InscriptionAuditEntra
{
    private static readonly string[] Etendues =
    {
        "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All", "DelegatedPermissionGrant.ReadWrite.All", "User.Read",
    };

    /// <summary>Droits applicatifs de Microsoft Graph accordes (lecture seule).</summary>
    public static readonly IReadOnlyList<(string Valeur, string Raison)> Droits = new[]
    {
        ("User.Read.All", "lire les comptes, leurs licences et leurs attributs de synchronisation"),
        ("AuditLog.Read.All", "lire les dates de dernière connexion et l'enregistrement des méthodes MFA"),
        ("RoleManagement.Read.Directory", "lire les titulaires des rôles d'administration"),
        ("LicenseAssignment.Read.All", "lire le nom des licences du locataire"),
        ("MailboxSettings.Read", "lire le type de boîte aux lettres (utilisateur, partagée, salle) ; jamais le contenu des messages"),
    };

    public const string NomApplication = "VigieAD - Audit Entra ID";

    private readonly IHttpClientFactory _http;
    private readonly ILogger<InscriptionAuditEntra> _log;
    private readonly object _verrou = new();
    private RetourLocalMicrosoft? _retour;
    private bool _miseAJour;

    /// <summary>La connexion en cours sert a mettre a jour les autorisations d'une application existante.</summary>
    public bool MiseAJour { get { lock (_verrou) return _retour is not null && _miseAJour; } }

    public InscriptionAuditEntra(IHttpClientFactory http, ILogger<InscriptionAuditEntra> log) { _http = http; _log = log; }

    public sealed record Resultat(string TenantId, string ClientId, string ApplicationObjetId, string Nom, string Administrateur, List<string> Avertissements);
    public sealed record EtatDemande(string UrlAutorisation, DateTime Expiration, bool Recu);

    public EtatDemande? Etat()
    {
        lock (_verrou)
        {
            if (_retour is null) return null;
            if (_retour.Expiration < DateTime.UtcNow) { _retour.Dispose(); _retour = null; return null; }
            return new EtatDemande(_retour.UrlAutorisation, _retour.Expiration, _retour.Recu);
        }
    }

    public void Annuler() { lock (_verrou) { _retour?.Dispose(); _retour = null; } }

    public EtatDemande Demarrer(string pageRetour, bool miseAJour = false)
    {
        var r = new RetourLocalMicrosoft(Etendues, pageRetour);
        lock (_verrou) { _retour?.Dispose(); _retour = r; _miseAJour = miseAJour; }
        return new EtatDemande(r.UrlAutorisation, r.Expiration, false);
    }

    public async Task<Resultat?> TerminerAsync(Func<X509Certificate2> fabriquerCertificat, CancellationToken ct)
    {
        var (r, maj) = Courant();
        if (maj) throw new EchecInscription("Une mise à jour des autorisations est en cours : terminez-la ou annulez-la.");
        using var client = _http.CreateClient("entra");
        (string Jeton, DateTime Expiration)? j;
        try { j = await r.EchangerAsync(client, Etendues, ct); }
        catch { Annuler(); throw; }
        if (j is null) return null;
        Annuler();
        return await CreerAsync(j.Value.Jeton, fabriquerCertificat, ct);
    }

    private (RetourLocalMicrosoft Retour, bool MiseAJour) Courant()
    {
        lock (_verrou)
        {
            if (_retour is null || _retour.Expiration < DateTime.UtcNow) throw new EchecInscription("La connexion Microsoft a expiré. Recommencez.");
            return (_retour, _miseAJour);
        }
    }

    /// <summary>
    /// Ajoute a l'application d'audit existante les droits applicatifs qui lui manquent (applications creees avant la 1.3).
    /// Renvoie null si la connexion Microsoft n'est pas terminee, sinon les droits ajoutes et les avertissements.
    /// </summary>
    public async Task<(List<string> Ajoutes, List<string> Avertissements)?> TerminerMiseAJourAsync(string clientId, CancellationToken ct)
    {
        var (r, maj) = Courant();
        if (!maj) throw new EchecInscription("Aucune mise à jour des autorisations n'est en cours.");
        using var client = _http.CreateClient("entra");
        (string Jeton, DateTime Expiration)? j;
        try { j = await r.EchangerAsync(client, Etendues, ct); }
        catch { Annuler(); throw; }
        if (j is null) return null;
        Annuler();

        using var g = _http.CreateClient("entra");
        g.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", j.Value.Jeton);
        var avertissements = new List<string>();
        var moiId = (string)(await Appel(g, HttpMethod.Get, "/me?$select=id", null, ct))["id"]!;
        var spGraphNoeud = (await Appel(g, HttpMethod.Get, $"/servicePrincipals?$filter=appId eq '{AppIdGraph}'&$select=id,appRoles", null, ct))["value"]![0]!;
        var spGraphId = (string)spGraphNoeud["id"]!;
        var cible = Uri.EscapeDataString(clientId);
        var app = (await Appel(g, HttpMethod.Get, $"/applications?$filter=appId eq '{cible}'&$select=id,displayName", null, ct))["value"]?.AsArray().FirstOrDefault()
            ?? throw new EchecInscription("application d'audit introuvable dans ce locataire : connectez-vous avec un compte du bon locataire, ou oubliez puis recréez l'application.");
        var sp = (await Appel(g, HttpMethod.Get, $"/servicePrincipals?$filter=appId eq '{cible}'&$select=id", null, ct))["value"]?.AsArray().FirstOrDefault()
            ?? throw new EchecInscription("principal de service de l'application d'audit introuvable : oubliez puis recréez l'application.");
        var spId = (string)sp["id"]!;

        var ids = new List<(string Valeur, string Id)>();
        foreach (var (valeur, _) in Droits)
        {
            var role = spGraphNoeud["appRoles"]!.AsArray().FirstOrDefault(x => string.Equals((string?)x?["value"], valeur, StringComparison.Ordinal));
            ids.Add((valeur, (string?)role?["id"] ?? throw new EchecInscription($"droit « {valeur} » introuvable dans Microsoft Graph.")));
        }
        // Autorisations declarees (affichees dans Entra ID), puis consentement des droits manquants uniquement.
        await Appel(g, HttpMethod.Patch, $"/applications/{(string)app["id"]!}", new JsonObject
        {
            ["requiredResourceAccess"] = new JsonArray(new JsonObject
            {
                ["resourceAppId"] = AppIdGraph,
                ["resourceAccess"] = new JsonArray(ids.Select(x => (JsonNode)new JsonObject { ["id"] = x.Id, ["type"] = "Role" }).ToArray()),
            }),
        }, ct);
        var existants = (await Appel(g, HttpMethod.Get, $"/servicePrincipals/{spId}/appRoleAssignments", null, ct))["value"]!.AsArray()
            .Where(x => string.Equals((string?)x?["resourceId"], spGraphId, StringComparison.OrdinalIgnoreCase))
            .Select(x => (string?)x?["appRoleId"]).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var ajoutes = new List<string>();
        foreach (var (valeur, id) in ids.Where(x => !existants.Contains(x.Id)))
        {
            await AppelAvecRepetition(g, HttpMethod.Post, $"/servicePrincipals/{spGraphId}/appRoleAssignedTo", new JsonObject
            {
                ["principalId"] = spId, ["resourceId"] = spGraphId, ["appRoleId"] = id,
            }, ct);
            ajoutes.Add(valeur);
        }
        try { await RetirerDroitsOutilAsync(g, moiId, spGraphId, Etendues, avertissements, ct); }
        catch (Exception e)
        {
            _log.LogWarning(e, Traducteur.Log("Retrait des droits de l'outil Graph impossible"));
            avertissements.Add("Les droits temporaires accordés à « Microsoft Graph Command Line Tools » n'ont pas pu être retirés automatiquement : retirez-les dans Entra ID > Applications d'entreprise > Microsoft Graph Command Line Tools > Autorisations.");
        }
        return (ajoutes, avertissements);
    }

    private async Task<Resultat> CreerAsync(string jeton, Func<X509Certificate2> fabriquerCertificat, CancellationToken ct)
    {
        using var g = _http.CreateClient("entra");
        g.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jeton);
        var avertissements = new List<string>();

        var moi = await Appel(g, HttpMethod.Get, "/me?$select=id,userPrincipalName", null, ct);
        var moiId = (string)moi["id"]!;
        var upn = (string)moi["userPrincipalName"]!;
        var orga = await Appel(g, HttpMethod.Get, "/organization?$select=id,displayName,verifiedDomains", null, ct);
        var o = orga["value"]![0]!;
        var tenantId = (string)o["id"]!;
        var nom = (string?)o["verifiedDomains"]?.AsArray().FirstOrDefault(d => (bool?)d?["isDefault"] == true)?["name"] ?? (string?)o["displayName"] ?? "Entra ID";
        var spGraph = await Appel(g, HttpMethod.Get, $"/servicePrincipals?$filter=appId eq '{AppIdGraph}'&$select=id,appRoles", null, ct);
        var spGraphNoeud = spGraph["value"]![0]!;
        var spGraphId = (string)spGraphNoeud["id"]!;

        // Identifiants des droits applicatifs, retrouves par leur nom dans le principal de service Microsoft Graph.
        var idsDroits = new List<string>();
        foreach (var (valeur, _) in Droits)
        {
            var role = spGraphNoeud["appRoles"]!.AsArray().FirstOrDefault(x => string.Equals((string?)x?["value"], valeur, StringComparison.Ordinal));
            idsDroits.Add((string?)role?["id"] ?? throw new EchecInscription($"droit « {valeur} » introuvable dans Microsoft Graph."));
        }

        string? appObjetId = null;
        try
        {
            var certificat = fabriquerCertificat();
            var app = await Appel(g, HttpMethod.Post, "/applications", new JsonObject
            {
                ["displayName"] = NomApplication,
                ["signInAudience"] = "AzureADMyOrg",
                ["isFallbackPublicClient"] = false,
                ["notes"] = Traducteur.Serveur("Créée par VigieAD pour l'audit des comptes Entra ID. Lecture seule, authentification par certificat uniquement, aucune connexion d'utilisateur."),
                ["web"] = new JsonObject { ["implicitGrantSettings"] = new JsonObject { ["enableIdTokenIssuance"] = false, ["enableAccessTokenIssuance"] = false } },
                ["requiredResourceAccess"] = new JsonArray(new JsonObject
                {
                    ["resourceAppId"] = AppIdGraph,
                    ["resourceAccess"] = new JsonArray(idsDroits.Select(id => (JsonNode)new JsonObject { ["id"] = id, ["type"] = "Role" }).ToArray()),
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

            // Aucun utilisateur ne peut se connecter a cette application : elle ne sert qu'a la collecte du serveur.
            var sp = await AppelAvecRepetition(g, HttpMethod.Post, "/servicePrincipals", new JsonObject
            {
                ["appId"] = clientId,
                ["appRoleAssignmentRequired"] = true,
                ["accountEnabled"] = true,
            }, ct);
            var spId = (string)sp["id"]!;

            // Consentement administrateur des droits applicatifs (lecture seule).
            foreach (var id in idsDroits)
                await AppelAvecRepetition(g, HttpMethod.Post, $"/servicePrincipals/{spGraphId}/appRoleAssignedTo", new JsonObject
                {
                    ["principalId"] = spId,
                    ["resourceId"] = spGraphId,
                    ["appRoleId"] = id,
                }, ct);

            try { await RetirerDroitsOutilAsync(g, moiId, spGraphId, Etendues, avertissements, ct); }
            catch (Exception e)
            {
                _log.LogWarning(e, Traducteur.Log("Retrait des droits de l'outil Graph impossible"));
                avertissements.Add("Les droits temporaires accordés à « Microsoft Graph Command Line Tools » n'ont pas pu être retirés automatiquement : retirez-les dans Entra ID > Applications d'entreprise > Microsoft Graph Command Line Tools > Autorisations.");
            }
            return new Resultat(tenantId, clientId, appObjetId, nom, upn, avertissements);
        }
        catch
        {
            if (appObjetId is not null)
            {
                try { await Appel(g, HttpMethod.Delete, $"/applications/{appObjetId}", null, CancellationToken.None); }
                catch { /* retour arriere au mieux */ }
            }
            throw;
        }
    }
}
