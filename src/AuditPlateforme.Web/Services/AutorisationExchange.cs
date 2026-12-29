using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using static AuditPlateforme.Web.Services.EnregistrementEntra;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Autorise l'application de VigieAD a envoyer depuis UNE seule boite (Exchange RBAC for Applications : role
/// « Application Mail.Send » limite a la boite), sans PowerShell. Connexion Microsoft par le navigateur du serveur ;
/// l'acces administrateur n'est jamais conserve et les droits temporaires de l'outil Microsoft sont retires a la fin.
/// Utilise l'API beta de Microsoft Graph (roleManagement/exchange) pour la seule mise en place : l'envoi quotidien n'en depend pas.
/// En cas d'echec, les commandes PowerShell restent la voie de secours.
/// </summary>
public sealed class AutorisationExchange
{
    private const string Beta = "https://graph.microsoft.com/beta";
    private static readonly string[] Etendues = { "RoleManagement.ReadWrite.Exchange", "User.ReadBasic.All", "DelegatedPermissionGrant.ReadWrite.All", "User.Read" };
    public const string RoleEnvoi = "Application Mail.Send";
    public const string MessageDelai = "Microsoft peut mettre jusqu'à 2 heures à appliquer ce droit : si le mail de test échoue d'ici là (accès refusé), patientez puis réessayez.";

    private readonly IHttpClientFactory _http;
    private readonly ILogger<AutorisationExchange> _log;
    private readonly object _verrou = new();
    private RetourLocalMicrosoft? _retour;
    private string _boite = "";

    public AutorisationExchange(IHttpClientFactory http, ILogger<AutorisationExchange> log) { _http = http; _log = log; }

    public sealed record EtatDemande(string UrlAutorisation, DateTime Expiration, bool Recu, string Boite);
    public sealed record Resultat(string Boite, string Administrateur, bool DejaPresent, List<string> Avertissements, int AnciensRetires = 0);
    public sealed class EchecAutorisation(string message) : Exception(message);

    public EtatDemande? Etat()
    {
        lock (_verrou)
        {
            if (_retour is null) return null;
            if (_retour.Expiration < DateTime.UtcNow) { _retour.Dispose(); _retour = null; return null; }
            return new EtatDemande(_retour.UrlAutorisation, _retour.Expiration, _retour.Recu, _boite);
        }
    }

    public void Annuler() { lock (_verrou) { _retour?.Dispose(); _retour = null; } }

    public EtatDemande Demarrer(string boite, string pageRetour)
    {
        var r = new RetourLocalMicrosoft(Etendues, pageRetour);
        lock (_verrou) { _retour?.Dispose(); _retour = r; _boite = boite; }
        return new EtatDemande(r.UrlAutorisation, r.Expiration, false, boite);
    }

    /// <summary>Null tant que Microsoft n'a pas renvoye le navigateur. spId = principal de service de l'application de VigieAD.</summary>
    public async Task<Resultat?> TerminerAsync(string boiteAttendue, string spId, CancellationToken ct)
    {
        RetourLocalMicrosoft r;
        string boite;
        lock (_verrou)
        {
            if (_retour is null || _retour.Expiration < DateTime.UtcNow) throw new EchecAutorisation("La connexion Microsoft a expiré. Recommencez.");
            r = _retour; boite = _boite;
        }
        // La boite ne peut pas changer entre la demande et la fin (formulaire modifie entre-temps).
        if (!string.Equals(boite, boiteAttendue, StringComparison.OrdinalIgnoreCase)) { Annuler(); throw new EchecAutorisation("L'adresse d'expéditeur a changé pendant la connexion. Recommencez."); }
        using var client = _http.CreateClient("entra");
        (string Jeton, DateTime Expiration)? j;
        try { j = await r.EchangerAsync(client, Etendues, ct); }
        catch { Annuler(); throw; }
        if (j is null) return null;
        Annuler();

        using var g = _http.CreateClient("entra");
        g.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", j.Value.Jeton);
        var avertissements = new List<string>();
        string? moiId = null;
        try
        {
            var moi = await Appel(g, HttpMethod.Get, "/me?$select=id,userPrincipalName", null, ct);
            moiId = (string)moi["id"]!;
            // 1. Boite d'envoi (objet utilisateur) : la portee du role est limitee a ce seul objet.
            JsonNode u;
            try { u = await Appel(g, HttpMethod.Get, $"/users/{Uri.EscapeDataString(boite)}?$select=id,mail,userPrincipalName", null, ct); }
            catch (EchecGraph e) when (e.Statut == HttpStatusCode.NotFound)
            { throw new EchecAutorisation($"aucun utilisateur « {boite} » dans ce locataire. L'adresse d'expéditeur doit être celle d'une boîte du locataire (utilisateur ou boîte partagée), sous son adresse principale."); }
            var boiteId = (string)u["id"]!;

            // 2. Role « Application Mail.Send » d'Exchange.
            var defs = await Beta_(g, HttpMethod.Get, $"/roleManagement/exchange/roleDefinitions?$filter=displayName eq '{RoleEnvoi}'&$select=id,displayName", null, ct);
            var roleId = (string?)defs["value"]?.AsArray().FirstOrDefault()?["id"]
                ?? throw new EchecAutorisation($"rôle Exchange « {RoleEnvoi} » introuvable.");

            // 3. Attribution deja presente ? (relance du bouton)
            var principal = $"/ServicePrincipals/{spId}";
            var portee = $"/Users/{boiteId}";
            var deja = false;
            List<JsonNode>? attributions = null;
            try
            {
                var existantes = await Beta_(g, HttpMethod.Get, $"/roleManagement/exchange/roleAssignments?$filter=principalId eq '{principal}'", null, ct);
                attributions = existantes["value"]?.AsArray().OfType<JsonNode>().Where(a => (string?)a["roleDefinitionId"] == roleId).ToList() ?? new();
                deja = attributions.Any(a => string.Equals((string?)a["directoryScopeId"], portee, StringComparison.OrdinalIgnoreCase));
            }
            catch (EchecGraph e) { _log.LogInformation(e, Traducteur.Log("Lecture des attributions Exchange impossible (filtre non pris en charge ?)")); }

            if (!deja)
                await Beta_(g, HttpMethod.Post, "/roleManagement/exchange/roleAssignments", new JsonObject
                {
                    ["principalId"] = principal,
                    ["roleDefinitionId"] = roleId,
                    ["directoryScopeId"] = portee,
                }, ct);
            // 4. Droit d'envoi des anciennes boites retire : l'application ne doit pouvoir envoyer que depuis la boite actuelle.
            //    Seules les attributions de CE principal et de CE role sont concernees, jamais celles d'une autre application.
            var retires = 0;
            if (attributions is null)
                avertissements.Add("Les droits d'envoi éventuellement accordés à d'anciennes boîtes n'ont pas pu être vérifiés : relancez les commandes PowerShell, elles les retirent.");
            else
                foreach (var a in attributions.Where(a => !string.Equals((string?)a["directoryScopeId"], portee, StringComparison.OrdinalIgnoreCase)))
                {
                    var id = (string?)a["id"];
                    if (string.IsNullOrEmpty(id)) continue;
                    try { await Beta_(g, HttpMethod.Delete, $"/roleManagement/exchange/roleAssignments/{Uri.EscapeDataString(id)}", null, ct); retires++; }
                    catch (EchecGraph e)
                    {
                        _log.LogWarning(e, Traducteur.Log("Retrait d'un ancien droit d'envoi Exchange impossible"));
                        avertissements.Add($"Un ancien droit d'envoi (portée « {(string?)a["directoryScopeId"]} ») n'a pas pu être retiré : relancez les commandes PowerShell, elles le retirent.");
                    }
                }
            return new Resultat((string?)u["mail"] ?? boite, (string)moi["userPrincipalName"]!, deja, avertissements, retires);
        }
        finally
        {
            // Droits temporaires de l'outil Microsoft retires, meme en cas d'echec (RoleManagement.ReadWrite.Exchange est puissant).
            if (moiId is not null)
            try { await RetirerDroitsOutilAsync(g, moiId, await SpGraphAsync(g, ct), Etendues, avertissements, CancellationToken.None); }
            catch (Exception e)
            {
                _log.LogWarning(e, Traducteur.Log("Retrait des droits de l'outil Graph impossible"));
                avertissements.Add("Les droits temporaires accordés à « Microsoft Graph Command Line Tools » n'ont pas pu être retirés automatiquement : retirez-les dans Entra ID > Applications d'entreprise > Microsoft Graph Command Line Tools > Autorisations.");
            }
        }
    }

    private static async Task<string> SpGraphAsync(HttpClient g, CancellationToken ct)
        => (string)(await Appel(g, HttpMethod.Get, $"/servicePrincipals?$filter=appId eq '{AppIdGraph}'&$select=id", null, ct))["value"]![0]!["id"]!;

    private static async Task<JsonNode> Beta_(HttpClient g, HttpMethod methode, string chemin, JsonObject? corps, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(methode, Beta + chemin);
        if (corps is not null) req.Content = new StringContent(corps.ToJsonString(), Encoding.UTF8, "application/json");
        using var rep = await g.SendAsync(req, ct);
        var texte = await rep.Content.ReadAsStringAsync(ct);
        if (!rep.IsSuccessStatusCode)
        {
            string message;
            try { message = (string?)JsonNode.Parse(texte)?["error"]?["message"] ?? texte; } catch (JsonException) { message = texte; }
            if (message.Length > 400) message = message[..400];
            throw new EchecGraph(rep.StatusCode, $"{methode} {chemin.Split('?')[0]} : {message}");
        }
        return string.IsNullOrWhiteSpace(texte) ? new JsonObject() : JsonNode.Parse(texte)!;
    }

    /// <summary>Aide au diagnostic des erreurs courantes.</summary>
    public static string Diagnostic(Exception e)
    {
        var m = e.Message;
        if (e is EchecGraph { Statut: HttpStatusCode.Forbidden })
            return m + " — droits insuffisants : connectez-vous avec un compte Administrateur Exchange ou Administrateur général, et acceptez l'autorisation « gérer les rôles Exchange ».";
        if (m.Contains("ServicePrincipal", StringComparison.OrdinalIgnoreCase) || m.Contains("principal", StringComparison.OrdinalIgnoreCase) && m.Contains("not found", StringComparison.OrdinalIgnoreCase))
            return m + " — Exchange ne connaît pas encore l'application : exécutez les commandes PowerShell ci-dessous (elles déclarent l'application dans Exchange), puis réessayez le bouton si besoin.";
        if (e is HttpRequestException or TaskCanceledException)
            return m + " — le serveur ne joint pas graph.microsoft.com ou login.microsoftonline.com (TCP 443 sortant requis).";
        return m;
    }
}
