using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using AuditPlateforme.Web.Data;
using static AuditPlateforme.Web.Services.EnregistrementEntra;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Gestion des roles Lecteur / Administrateur depuis l'application.
/// Les droits d'ecriture dans Entra ne sont jamais detenus par la plateforme : un administrateur se connecte depuis le
/// navigateur du serveur (code d'autorisation + PKCE, voir RetourLocalMicrosoft), le jeton reste en memoire 20 minutes au plus, lie a cet administrateur, puis est oublie
/// et les droits temporaires accordes a l'outil Microsoft sont retires.
/// </summary>
public sealed class GestionRoles
{
    // Lecture des affectations : lecture seule des applications. DelegatedPermissionGrant.ReadWrite.All sert uniquement a
    // retirer, a la fermeture, le consentement temporaire accorde a l'outil Microsoft (sans lui, il resterait en place).
    private static readonly string[] EtenduesLecture = { "Application.Read.All", "DelegatedPermissionGrant.ReadWrite.All", "User.Read" };
    // Ecriture : demandee seulement pour declarer l'adresse du site ou activer les roles.
    private static readonly string[] EtenduesEcriture =
        { "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All", "DelegatedPermissionGrant.ReadWrite.All", "User.Read" };
    private static readonly string[] EtenduesARetirer = EtenduesLecture.Union(EtenduesEcriture).ToArray();
    private static readonly TimeSpan DureeMax = TimeSpan.FromMinutes(20);

    private readonly IHttpClientFactory _http;
    private readonly BaseDonnees _db;
    private readonly ILogger<GestionRoles> _log;
    private readonly object _verrou = new();
    private Session? _s;

    public GestionRoles(IHttpClientFactory http, BaseDonnees db, ILogger<GestionRoles> log) { _http = http; _db = db; _log = log; }

    private sealed class Session
    {
        public required string Proprietaire { get; init; }
        public RetourLocalMicrosoft? Retour { get; set; }
        public string? Jeton { get; set; }
        public DateTime Expiration { get; set; }
        public bool Ecriture { get; init; }
        public string[] Etendues => Ecriture ? EtenduesEcriture : EtenduesLecture;
    }

    public sealed record Etat(bool EnAttente, bool Active, bool Recu, string? Url, DateTime? Expiration, bool Ecriture = false);

    public Etat EtatPour(string proprietaire)
    {
        lock (_verrou)
        {
            if (_s is null || _s.Expiration < DateTime.UtcNow) { _s?.Retour?.Dispose(); _s = null; return new Etat(false, false, false, null, null); }
            if (_s.Proprietaire != proprietaire) return new Etat(false, false, false, null, null);
            return _s.Jeton is null
                ? new Etat(true, false, _s.Retour!.Recu, _s.Retour.UrlAutorisation, _s.Expiration, _s.Ecriture)
                : new Etat(false, true, false, null, _s.Expiration, _s.Ecriture);
        }
    }

    /// <summary>Vrai si un autre administrateur a une session en cours.</summary>
    public bool OccupeParAutre(string proprietaire)
    {
        lock (_verrou) return _s is not null && _s.Expiration > DateTime.UtcNow && _s.Proprietaire != proprietaire;
    }

    /// <summary>Prepare la connexion et renvoie l'URL Microsoft vers laquelle envoyer le navigateur du serveur.</summary>
    public string Demarrer(string proprietaire, string pageRetour, bool ecriture)
    {
        if (OccupeParAutre(proprietaire)) throw new EchecInscription("Un autre administrateur gère déjà les rôles. Réessayez dans quelques minutes.");
        var retour = new RetourLocalMicrosoft(ecriture ? EtenduesEcriture : EtenduesLecture, pageRetour);
        lock (_verrou) { _s?.Retour?.Dispose(); _s = new Session { Proprietaire = proprietaire, Retour = retour, Expiration = retour.Expiration, Ecriture = ecriture }; }
        return retour.UrlAutorisation;
    }

    /// <summary>Vrai quand la connexion est terminee.</summary>
    public async Task<bool> TerminerConnexionAsync(string proprietaire, CancellationToken ct)
    {
        Session s;
        lock (_verrou)
        {
            if (_s is null || _s.Proprietaire != proprietaire || _s.Retour is null) throw new EchecInscription("Aucune connexion en attente. Recommencez.");
            s = _s;
        }
        (string Jeton, DateTime Expiration)? r;
        try { r = await s.Retour.EchangerAsync(_http.CreateClient("entra"), s.Etendues, ct); }
        catch { lock (_verrou) { s.Retour.Dispose(); if (_s == s) _s = null; } throw; }
        if (r is null) return false;
        lock (_verrou)
        {
            s.Retour.Dispose();
            s.Retour = null;
            s.Jeton = r.Value.Jeton;
            s.Expiration = new[] { r.Value.Expiration.AddMinutes(-2), DateTime.UtcNow + DureeMax }.Min();
        }
        return true;
    }

    public async Task<List<string>> FermerAsync(string proprietaire, CancellationToken ct)
    {
        var avertissements = new List<string>();
        string? jeton;
        lock (_verrou)
        {
            jeton = _s?.Proprietaire == proprietaire ? _s.Jeton : null;
            if (_s?.Proprietaire == proprietaire) { _s.Retour?.Dispose(); _s = null; }
        }
        if (jeton is null) return avertissements;
        try
        {
            var g = Client(jeton);
            var moi = (string)(await Appel(g, HttpMethod.Get, "/me?$select=id", null, ct))["id"]!;
            var spGraph = await Appel(g, HttpMethod.Get, $"/servicePrincipals?$filter=appId eq '{AppIdGraph}'&$select=id", null, ct);
            await RetirerDroitsOutilAsync(g, moi, (string)spGraph["value"]![0]!["id"]!, EtenduesARetirer, avertissements, ct);
        }
        catch (Exception e)
        {
            _log.LogWarning(e, Traducteur.Log("Retrait des droits de l'outil Graph"));
            avertissements.Add("Les droits temporaires accordés à « Microsoft Graph Command Line Tools » n'ont pas pu être retirés : retirez-les dans Entra ID > Applications d'entreprise > Microsoft Graph Command Line Tools > Autorisations.");
        }
        return avertissements;
    }

    private HttpClient Client(string jeton)
    {
        var g = _http.CreateClient("entra");
        g.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jeton);
        return g;
    }

    private HttpClient ClientActif(string proprietaire, bool ecriture = false)
    {
        lock (_verrou)
        {
            if (_s is null || _s.Proprietaire != proprietaire || _s.Jeton is null || _s.Expiration < DateTime.UtcNow)
                throw new EchecInscription("La session Microsoft a expiré. Reconnectez-vous.");
            if (ecriture && !_s.Ecriture)
                throw new EchecInscription("Cette action demande une connexion avec les droits d'écriture : cliquez sur « Se connecter avec les droits d'écriture ».");
            return Client(_s.Jeton);
        }
    }

    private async Task<(string AppObjet, string Sp, JsonArray Roles)> ApplicationAsync(HttpClient g, CancellationToken ct)
    {
        var p = _db.LireParametres();
        var app = await Appel(g, HttpMethod.Get, $"/applications(appId='{p.EntraClientId}')?$select=id,appRoles", null, ct);
        var sp = await Appel(g, HttpMethod.Get, $"/servicePrincipals(appId='{p.EntraClientId}')?$select=id", null, ct);
        return ((string)app["id"]!, (string)sp["id"]!, app["appRoles"]?.AsArray() ?? new JsonArray());
    }

    /// <summary>
    /// Declare l'adresse du site (Parametres) comme adresse de redirection de l'application Entra.
    /// Les adresses deja declarees sont conservees : aucune connexion en cours n'est coupee.
    /// </summary>
    public async Task DeclarerAdresseAsync(string proprietaire, CancellationToken ct)
    {
        var g = ClientActif(proprietaire, ecriture: true);
        var p = _db.LireParametres();
        var adresse = p.AdresseSite;
        if (string.IsNullOrEmpty(adresse) || !Valider.Hote(adresse.Split(':')[0]))
            throw new EchecInscription("Renseignez d'abord une adresse valide dans Paramètres.");
        var app = await Appel(g, HttpMethod.Get, $"/applications(appId='{p.EntraClientId}')?$select=id,web", null, ct);
        var uris = app["web"]?["redirectUris"]?.AsArray().Select(u => (string)u!).ToList() ?? new List<string>();
        var nouvelle = $"https://{adresse}/signin-oidc";
        if (!uris.Contains(nouvelle, StringComparer.OrdinalIgnoreCase)) uris.Add(nouvelle);
        await Appel(g, HttpMethod.Patch, $"/applications/{(string)app["id"]!}", new JsonObject
        {
            ["web"] = new JsonObject
            {
                ["redirectUris"] = new JsonArray(uris.Select(u => (JsonNode)JsonValue.Create(u)!).ToArray()),
                ["logoutUrl"] = $"https://{adresse}/signout-callback-oidc",
            },
        }, ct);
        p = _db.LireParametres();
        p.AdresseDeclareeEntra = adresse;
        _db.EnregistrerParametres(p);
    }

    /// <summary>
    /// Cree les roles dans l'application s'ils manquent, puis convertit les anciennes affectations
    /// (acces par defaut, sans role) en role Administrateur : personne ne perd son acces.
    /// </summary>
    public async Task<int> ActiverAsync(string proprietaire, CancellationToken ct)
    {
        var g = ClientActif(proprietaire, ecriture: true);
        var (appObjet, sp, roles) = await ApplicationAsync(g, ct);
        string? IdDe(string valeur) => roles.FirstOrDefault(r => (string?)r?["value"] == valeur)?["id"]?.GetValue<string>();
        var admin = IdDe(RolesPlateforme.ValeurAdministrateur);
        var lecteur = IdDe(RolesPlateforme.ValeurLecteur);
        if (admin is null || lecteur is null)
        {
            admin ??= Guid.NewGuid().ToString();
            lecteur ??= Guid.NewGuid().ToString();
            var nouveaux = new JsonArray(roles.Where(r => (string?)r?["value"] is not (RolesPlateforme.ValeurAdministrateur or RolesPlateforme.ValeurLecteur))
                .Select(r => r!.DeepClone()).Concat(DefinitionRoles(admin, lecteur).Select(r => r!.DeepClone())).ToArray());
            await Appel(g, HttpMethod.Patch, $"/applications/{appObjet}", new JsonObject { ["appRoles"] = nouveaux }, ct);
        }

        var convertis = 0;
        var existantes = await Appel(g, HttpMethod.Get, $"/servicePrincipals/{sp}/appRoleAssignedTo?$top=999", null, ct);
        foreach (var a in existantes["value"]!.AsArray())
        {
            if ((string?)a!["appRoleId"] != Guid.Empty.ToString()) continue;
            await AppelAvecRepetition(g, HttpMethod.Post, $"/servicePrincipals/{sp}/appRoleAssignedTo", new JsonObject
            { ["principalId"] = (string)a["principalId"]!, ["resourceId"] = sp, ["appRoleId"] = admin }, ct);
            await Appel(g, HttpMethod.Delete, $"/servicePrincipals/{sp}/appRoleAssignedTo/{(string)a["id"]!}", null, ct);
            convertis++;
        }

        var p = _db.LireParametres();
        p.EntraApplicationObjetId = appObjet;
        p.EntraServicePrincipalId = sp;
        p.RoleAdministrateurId = admin;
        p.RoleLecteurId = lecteur;
        p.RolesActifs = true;
        _db.EnregistrerParametres(p);
        await ListerAsync(proprietaire, ct);
        return convertis;
    }

    public async Task<List<AffectationRole>> ListerAsync(string proprietaire, CancellationToken ct)
    {
        var g = ClientActif(proprietaire);
        var p = _db.LireParametres();
        var sp = p.EntraServicePrincipalId ?? (await ApplicationAsync(g, ct)).Sp;
        var rep = await Appel(g, HttpMethod.Get, $"/servicePrincipals/{sp}/appRoleAssignedTo?$top=999", null, ct);
        var liste = rep["value"]!.AsArray().Select(a => new AffectationRole
        {
            Id = (string)a!["id"]!,
            PrincipalId = (string)a["principalId"]!,
            Nom = (string?)a["principalDisplayName"] ?? "",
            Type = (string?)a["principalType"] ?? "",
            Role = (string?)a["appRoleId"] == p.RoleAdministrateurId ? RolesPlateforme.Administrateur
                 : (string?)a["appRoleId"] == p.RoleLecteurId ? RolesPlateforme.Lecteur : "Aucun",
        }).OrderBy(a => a.Role).ThenBy(a => a.Nom).ToList();
        p.EntraServicePrincipalId = sp;
        p.Affectations = liste;
        p.AffectationsLuesLe = DateTime.UtcNow;
        _db.EnregistrerParametres(p);
        return liste;
    }

    // Affectation des groupes aux roles : uniquement dans Entra ID (Applications d'entreprise > VigieAD > Utilisateurs et groupes).
    // La plateforme ne fait que lire les affectations : surface d'attaque reduite (decision du 23/12/2026).
}
