using System.Net;
using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Audit des comptes Microsoft Entra ID par Microsoft Graph, en lecture seule, avec l'application d'audit dediee
/// (certificat, droits applicatifs User.Read.All, AuditLog.Read.All, RoleManagement.Read.Directory, et depuis la 1.3
/// LicenseAssignment.Read.All pour le nom des licences et MailboxSettings.Read pour le type de boite aux lettres).
/// Une donnee indisponible (licence Entra ID P1/P2 absente) n'est jamais comptee comme « pas d'anomalie » : la regle
/// correspondante est suspendue et l'information est signalee.
/// </summary>
public sealed class CollecteEntra
{
    private const string Graph = "https://graph.microsoft.com/v1.0";
    private const int MaxComptes = 200000;

    /// <summary>Roles d'annuaire sensibles (identifiants de modele, identiques dans tous les locataires).</summary>
    public static readonly IReadOnlyDictionary<string, string> RolesSensibles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["62e90394-69f5-4237-9190-012177145e10"] = "Administrateur général",
        ["e8611ab8-c189-46e8-94e1-60213ab1f814"] = "Administrateur de rôle privilégié",
        ["7be44c8a-adaf-4e2a-84d6-ab2649e08a13"] = "Administrateur d'authentification privilégié",
        ["194ae4cb-b126-40b2-bd5b-6091b380977d"] = "Administrateur de la sécurité",
        ["b1be1c3e-b65d-4f19-8427-f6fa0d97feb9"] = "Administrateur de l'accès conditionnel",
        ["8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2"] = "Administrateur d'identité hybride",
        ["9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"] = "Administrateur d'application",
        ["158c047a-c907-4556-b7ef-446551a6b5f7"] = "Administrateur d'application cloud",
        ["fe930be7-5e62-47db-91af-98c3a49a38b1"] = "Administrateur d'utilisateurs",
        ["c4e39bd9-1100-46d3-8c65-fb160da0071f"] = "Administrateur d'authentification",
        ["729827e3-9c14-49f7-bb1b-9608f156bbb8"] = "Administrateur du support technique",
        ["29232cdf-9323-42fd-ade2-1d097af3e4de"] = "Administrateur Exchange",
        ["f28a1f50-f6e7-4571-818b-6a12f2af6b6c"] = "Administrateur SharePoint",
        ["3a2c62db-5318-420d-8d74-23affee5d9d5"] = "Administrateur Intune",
        ["966707d0-3269-4727-9be2-8c3a10f19b9d"] = "Administrateur de mots de passe",
    };
    public const string AdministrateurGeneral = "62e90394-69f5-4237-9190-012177145e10";

    /// <summary>Methodes MFA faibles (SMS, appel, courriel) : contournables par echange de carte SIM ou hameconnage.</summary>
    private static readonly HashSet<string> MethodesFaibles = new(StringComparer.OrdinalIgnoreCase) { "mobilePhone", "alternateMobilePhone", "officePhone", "email" };

    public sealed class Resultat
    {
        public required Mesure Mesure { get; init; }
        public List<Anomalie> Anomalies { get; } = new();
        public List<CompteEntra> Comptes { get; } = new();
        public List<string> Messages { get; } = new();
        public string Nom { get; set; } = "";
        public bool ConnexionsDisponibles { get; set; }
        public bool MfaDisponible { get; set; }
        public bool LicencesDisponibles { get; set; }
        public bool TypesBoiteDisponibles { get; set; }
    }

    /// <summary>Boites sans titulaire (partagee, salle, equipement) : la connexion directe devrait y etre bloquee.</summary>
    public static bool EstRessource(CompteEntra c) => c.TypeBoite is "shared" or "room" or "equipment";

    /// <summary>Noms commerciaux des references de licence les plus courantes (sinon la reference Microsoft est affichee).</summary>
    private static readonly Dictionary<string, string> NomsLicences = new(StringComparer.OrdinalIgnoreCase)
    {
        ["SPE_E3"] = "Microsoft 365 E3", ["SPE_E5"] = "Microsoft 365 E5", ["SPE_F1"] = "Microsoft 365 F3", ["M365_F1"] = "Microsoft 365 F1",
        ["SPB"] = "Microsoft 365 Business Premium", ["O365_BUSINESS_PREMIUM"] = "Microsoft 365 Business Standard",
        ["O365_BUSINESS_ESSENTIALS"] = "Microsoft 365 Business Basic", ["O365_BUSINESS"] = "Microsoft 365 Apps for business",
        ["OFFICESUBSCRIPTION"] = "Microsoft 365 Apps for enterprise", ["STANDARDPACK"] = "Office 365 E1", ["ENTERPRISEPACK"] = "Office 365 E3",
        ["ENTERPRISEPREMIUM"] = "Office 365 E5", ["DESKLESSPACK"] = "Office 365 F3", ["EXCHANGESTANDARD"] = "Exchange Online (Plan 1)",
        ["EXCHANGEENTERPRISE"] = "Exchange Online (Plan 2)", ["EXCHANGEDESKLESS"] = "Exchange Online Kiosk", ["EXCHANGEARCHIVE_ADDON"] = "Exchange Online Archiving",
        ["AAD_PREMIUM"] = "Microsoft Entra ID P1", ["AAD_PREMIUM_P2"] = "Microsoft Entra ID P2", ["EMS"] = "Enterprise Mobility + Security E3",
        ["EMSPREMIUM"] = "Enterprise Mobility + Security E5", ["INTUNE_A"] = "Microsoft Intune Plan 1", ["ATP_ENTERPRISE"] = "Microsoft Defender for Office 365 (Plan 1)",
        ["THREAT_INTELLIGENCE"] = "Microsoft Defender for Office 365 (Plan 2)", ["MDATP_XPLAT"] = "Microsoft Defender for Endpoint P2",
        ["POWER_BI_STANDARD"] = "Power BI (gratuit)", ["POWER_BI_PRO"] = "Power BI Pro", ["FLOW_FREE"] = "Power Automate (gratuit)",
        ["POWERAPPS_DEV"] = "Power Apps Developer", ["TEAMS_EXPLORATORY"] = "Teams Exploratory", ["Microsoft_Teams_Exploratory_Dept"] = "Teams Exploratory",
        ["Microsoft_Teams_Enterprise_New"] = "Microsoft Teams Enterprise", ["MCOMEETADV"] = "Audioconférence Microsoft 365", ["MCOEV"] = "Teams Phone Standard",
        ["PHONESYSTEM_VIRTUALUSER"] = "Teams Phone Resource Account", ["MCOCAP"] = "Teams Shared Devices", ["VISIOCLIENT"] = "Visio Plan 2",
        ["PROJECTPROFESSIONAL"] = "Project Plan 3", ["Microsoft_365_Copilot"] = "Microsoft 365 Copilot", ["RIGHTSMANAGEMENT"] = "Azure Information Protection P1",
        ["WINDOWS_STORE"] = "Windows Store for Business", ["STREAM"] = "Microsoft Stream",
    };

    /// <summary>Nom lisible d'une reference de licence (skuPartNumber).</summary>
    public static string NomLicence(string reference) => NomsLicences.TryGetValue(reference, out var n) ? n : reference;

    private readonly IHttpClientFactory _http;
    private readonly CertificatClient _certificats;
    public CollecteEntra(IHttpClientFactory http, CertificatClient certificats) { _http = http; _certificats = certificats; }

    public sealed class EchecEntra(string message) : Exception(message);

    /// <summary>Message d'aide au diagnostic pour les erreurs les plus courantes.</summary>
    public static string Diagnostic(Exception e)
    {
        var m = e.Message;
        if (e is HttpRequestException or TaskCanceledException)
            return m + " — le serveur ne joint pas login.microsoftonline.com ou graph.microsoft.com (pare-feu, proxy ou DNS : TCP 443 sortant requis).";
        if (m.Contains("AADSTS700027", StringComparison.Ordinal) || m.Contains("AADSTS700024", StringComparison.Ordinal))
            return m + " — certificat refusé : vérifiez l'heure du serveur, ou recréez l'application si son certificat a été supprimé dans Entra ID.";
        if (m.Contains("AADSTS7000215", StringComparison.Ordinal) || m.Contains("AADSTS700016", StringComparison.Ordinal))
            return m + " — application introuvable dans le locataire : a-t-elle été supprimée ? Oubliez-la puis recréez-la.";
        if (m.Contains("Insufficient privileges", StringComparison.OrdinalIgnoreCase) || m.Contains("Authorization_RequestDenied", StringComparison.Ordinal))
            return m + " — droits de l'application d'audit insuffisants : consentement retiré dans Entra ID ? Vérifiez ses autorisations (User.Read.All, AuditLog.Read.All, RoleManagement.Read.Directory) ou recréez-la.";
        return m;
    }


    /// <summary>Jeton applicatif (client credentials + assertion signee par le certificat de l'application d'audit).</summary>
    public async Task<string> JetonAsync(Parametres p, CancellationToken ct)
    {
        System.Security.Cryptography.X509Certificates.X509Certificate2? lu;
        try { lu = _certificats.Lire(p.AuditEntraCertificatProtege); }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or FormatException)
        { throw new EchecEntra("certificat de l'application d'audit illisible (base restaurée sur un autre serveur ou clés de chiffrement changées) : oubliez puis recréez l'application (Configuration > Microsoft Entra ID)."); }
        using var cert = lu ?? throw new EchecEntra("certificat de l'application d'audit absent : recréez-la (Configuration > Microsoft Entra ID).");
        var client = _http.CreateClient("entra");
        using var rep = await client.PostAsync($"https://login.microsoftonline.com/{p.AuditEntraTenantId}/oauth2/v2.0/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = p.AuditEntraClientId,
            ["scope"] = "https://graph.microsoft.com/.default",
            ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = CertificatClient.CreerAssertion(cert, p.AuditEntraTenantId, p.AuditEntraClientId),
        }), ct);
        var json = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct));
        if (!rep.IsSuccessStatusCode) throw new EchecEntra("Microsoft a refusé l'authentification de l'application d'audit : " + Court((string?)json?["error_description"]));
        return (string)json!["access_token"]!;
    }

    private static string Court(string? s) => s is null ? "" : s.Length > 300 ? s[..300] : s;

    private sealed class Refus(HttpStatusCode statut, string message) : Exception(message) { public HttpStatusCode Statut { get; } = statut; }

    private static async Task<JsonNode> Lire(HttpClient g, string url, CancellationToken ct)
    {
        using var rep = await g.GetAsync(url.StartsWith("https://", StringComparison.Ordinal) ? url : Graph + url, ct);
        var texte = await rep.Content.ReadAsStringAsync(ct);
        if (!rep.IsSuccessStatusCode)
        {
            string message;
            try { message = (string?)JsonNode.Parse(texte)?["error"]?["message"] ?? texte; } catch (System.Text.Json.JsonException) { message = texte; }
            throw new Refus(rep.StatusCode, Court(message));
        }
        return JsonNode.Parse(texte)!;
    }

    /// <summary>Toutes les pages d'une liste Graph (@odata.nextLink, uniquement vers graph.microsoft.com).</summary>
    private static async Task<List<JsonNode>> Tout(HttpClient g, string url, CancellationToken ct)
    {
        var liste = new List<JsonNode>();
        string? suivant = url;
        while (suivant is not null && liste.Count < MaxComptes)
        {
            var page = await Lire(g, suivant, ct);
            foreach (var x in page["value"]!.AsArray()) if (x is not null) liste.Add(x);
            suivant = (string?)page["@odata.nextLink"];
            if (suivant is not null && !suivant.StartsWith(Graph + "/", StringComparison.Ordinal)) throw new EchecEntra("lien de page inattendu renvoyé par Microsoft Graph.");
        }
        return liste;
    }

    /// <summary>Test d'acces : authentification puis lecture d'un compte (droit User.Read.All).</summary>
    public async Task TesterAsync(Parametres p, CancellationToken ct)
    {
        using var g = await ClientAsync(p, ct);
        try { await Lire(g, "/users?$top=1&$select=id", ct); }
        catch (Refus e) { throw new EchecEntra($"lecture des comptes refusée ({(int)e.Statut}) : {e.Message}. Le consentement des droits de l'application d'audit a peut-être été retiré."); }
    }

    private async Task<HttpClient> ClientAsync(Parametres p, CancellationToken ct)
    {
        var jeton = await JetonAsync(p, ct);
        var g = _http.CreateClient("entra");
        g.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jeton);
        return g;
    }

    public async Task<Resultat> CollecterAsync(Parametres p, IReadOnlyCollection<CompteUtilisateur> comptesAD, DateTime jour, Action<string> noter, CancellationToken ct)
    {
        using var g = await ClientAsync(p, ct);
        var nom = string.IsNullOrWhiteSpace(p.AuditEntraNom) ? "Entra ID" : p.AuditEntraNom;
        var r = new Resultat { Mesure = new Mesure { Jour = jour, Cible = nom, Categorie = Categories.EntraID }, Nom = nom };
        r.Mesure.Id = Mesure.Cle(jour, nom, Categories.EntraID);

        noter("lecture des comptes");
        const string champs = "id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,externalUserState,onPremisesSyncEnabled,"
            + "onPremisesSamAccountName,onPremisesDomainName,assignedLicenses,passwordPolicies,lastPasswordChangeDateTime";
        List<JsonNode> utilisateurs;
        try
        {
            utilisateurs = await Tout(g, $"/users?$select={champs},signInActivity&$top=999", ct);
            r.ConnexionsDisponibles = true;
        }
        catch (Refus e) when (e.Statut is HttpStatusCode.Forbidden or HttpStatusCode.BadRequest)
        {
            // Dates de connexion : licence Entra ID P1/P2 requise. Les regles de dormance sont suspendues, pas reputees conformes.
            utilisateurs = await Tout(g, $"/users?$select={champs}&$top=999", ct);
            r.ConnexionsDisponibles = false;
            r.Messages.Add($"« {nom} » : dates de dernière connexion indisponibles (licence Entra ID P1 ou P2 requise) : les comptes dormants ne sont pas détectés.");
        }

        noter("lecture des rôles d'administration");
        var roles = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var admins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var nbAdminsGeneraux = 0;
        foreach (var role in await Tout(g, "/directoryRoles?$select=id,displayName,roleTemplateId&$expand=members($select=id)", ct))
        {
            var modele = (string?)role["roleTemplateId"] ?? "";
            if (!RolesSensibles.TryGetValue(modele, out var libelle)) continue;
            foreach (var m in role["members"]?.AsArray() ?? new JsonArray())
            {
                var id = (string?)m?["id"];
                if (id is null) continue;
                (roles.TryGetValue(id, out var l) ? l : roles[id] = new()).Add(libelle);
                admins.Add(id);
                if (modele == AdministrateurGeneral) nbAdminsGeneraux++;
            }
        }

        noter("lecture des méthodes MFA");
        var mfa = new Dictionary<string, (bool Enregistre, List<string> Methodes)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var x in await Tout(g, "/reports/authenticationMethods/userRegistrationDetails?$top=999", ct))
            {
                var id = (string?)x["id"];
                if (id is null) continue;
                var methodes = x["methodsRegistered"]?.AsArray().Select(v => (string?)v ?? "").Where(v => v.Length > 0).ToList() ?? new();
                mfa[id] = ((bool?)x["isMfaRegistered"] == true, methodes);
            }
            r.MfaDisponible = true;
        }
        catch (Refus e) when (e.Statut is HttpStatusCode.Forbidden or HttpStatusCode.BadRequest)
        {
            r.MfaDisponible = false;
            r.Messages.Add($"« {nom} » : état du MFA indisponible (licence Entra ID P1 ou P2 requise) : les comptes sans MFA ne sont pas détectés.");
        }

        noter("lecture des licences");
        var licences = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var x in await Tout(g, "/subscribedSkus?$select=skuId,skuPartNumber", ct))
                if ((string?)x["skuId"] is { } sku) licences[sku] = NomLicence((string?)x["skuPartNumber"] ?? sku);
            r.LicencesDisponibles = true;
        }
        catch (Refus e) when (e.Statut is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)
        {
            r.LicencesDisponibles = false;
            r.Messages.Add($"« {nom} » : noms des licences indisponibles (autorisation LicenseAssignment.Read.All absente) : mettez à jour les autorisations dans Configuration > Microsoft Entra ID.");
        }

        noter("lecture des types de boîte aux lettres");
        var boites = await TypesBoiteAsync(g, utilisateurs.Where(u => !string.Equals((string?)u["userType"], "Guest", StringComparison.OrdinalIgnoreCase))
            .Select(u => (string?)u["id"]).OfType<string>().ToList(), ct);
        r.TypesBoiteDisponibles = boites is not null;
        if (boites is null)
            r.Messages.Add($"« {nom} » : types de boîte aux lettres indisponibles (autorisation MailboxSettings.Read absente) : mettez à jour les autorisations dans Configuration > Microsoft Entra ID.");

        // Comptes AD audites, pour reperer un compte desactive dans l'AD mais encore actif dans Entra ID.
        var ad = comptesAD.GroupBy(c => (c.Cible.ToLowerInvariant(), c.Identifiant.ToLowerInvariant())).ToDictionary(x => x.Key, x => x.First());
        var urgence = new HashSet<string>(p.AuditEntraComptesUrgence, StringComparer.OrdinalIgnoreCase);
        var seuilInactif = p.ComptesJoursInactif ?? p.JoursInactif;
        var seuilObsolete = p.ComptesJoursObsolete ?? p.JoursObsolete;
        var maintenant = DateTime.UtcNow;

        foreach (var u in utilisateurs)
        {
            var id = (string)u["id"]!;
            var upn = (string?)u["userPrincipalName"] ?? id;
            var c = new CompteEntra
            {
                Cible = nom, ObjetId = id, Upn = upn, NomAffiche = (string?)u["displayName"],
                Invite = string.Equals((string?)u["userType"], "Guest", StringComparison.OrdinalIgnoreCase),
                Actif = (bool?)u["accountEnabled"] == true,
                Synchronise = (bool?)u["onPremisesSyncEnabled"] == true,
                DomaineAD = (string?)u["onPremisesDomainName"], IdentifiantAD = (string?)u["onPremisesSamAccountName"],
                Roles = roles.TryGetValue(id, out var lr) ? lr.Distinct().OrderBy(x => x).ToList() : new(),
                Privilegie = admins.Contains(id),
                Cree = Date(u["createdDateTime"]),
                Licencie = (u["assignedLicenses"]?.AsArray().Count ?? 0) > 0,
                Licences = (u["assignedLicenses"]?.AsArray() ?? new JsonArray()).Select(l => (string?)l?["skuId"]).OfType<string>()
                    .Select(sku => licences.TryGetValue(sku, out var nl) ? nl : sku).Distinct().OrderBy(x => x).ToList(),
                TypeBoite = boites is not null && boites.TryGetValue(id, out var tb) ? tb : null,
                EtatInvitation = (string?)u["externalUserState"],
                MdpChange = Date(u["lastPasswordChangeDateTime"]),
                MdpNExpireJamais = ((string?)u["passwordPolicies"] ?? "").Contains("DisablePasswordExpiration", StringComparison.OrdinalIgnoreCase),
                Urgence = urgence.Contains(upn),
                CollecteLe = maintenant,
            };
            if (r.ConnexionsDisponibles)
            {
                var s = u["signInActivity"];
                c.DerniereConnexion = new[] { Date(s?["lastSignInDateTime"]), Date(s?["lastNonInteractiveSignInDateTime"]), Date(s?["lastSuccessfulSignInDateTime"]) }.Max();
            }
            if (r.MfaDisponible) { if (mfa.TryGetValue(id, out var m)) { c.MfaEnregistre = m.Enregistre; c.MethodesMfa = m.Methodes; } else c.MfaEnregistre = false; }

            bool? desactiveAD = null;
            if (c.Synchronise && c.DomaineAD is { } dom && c.IdentifiantAD is { } sam && ad.TryGetValue((dom.ToLowerInvariant(), sam.ToLowerInvariant()), out var compteAD))
                desactiveAD = !compteAD.Actif;

            var jours = c.DerniereConnexion is { } dc ? (int)(maintenant - dc).TotalDays : c.Cree is { } cr ? (c.DerniereConnexion is null && r.ConnexionsDisponibles ? 9999 : (int)(maintenant - cr).TotalDays) : 9999;
            // Jamais connecte mais cree recemment : pas encore dormant.
            if (jours >= 9999 && c.Cree is { } cree2 && (maintenant - cree2).TotalDays <= Math.Max(seuilInactif, 30)) jours = (int)(maintenant - cree2).TotalDays;
            c.Usage = !c.Actif ? "Desactive" : !r.ConnexionsDisponibles ? "Inconnu" : c.Urgence ? "Urgence" : Regles.Usage(true, jours, seuilInactif, seuilObsolete, true);

            var ev = Evaluer(c, desactiveAD, maintenant, p);
            c.Criticite = ev.Criticite; c.Score = ev.Score; c.Raisons = string.Join(" ; ", ev.Raisons);
            r.Comptes.Add(c);
            r.Mesure.Total++;
            Compter(r.Mesure, c.Criticite);
            if (Criticites.EstAnomalie(c.Criticite))
                r.Anomalies.Add(new Anomalie { Cible = nom, Categorie = Categories.EntraID, Objet = upn, Criticite = c.Criticite, Score = c.Score, Raisons = c.Raisons });
        }

        // Regle de locataire : nombre d'administrateurs generaux.
        if (nbAdminsGeneraux > 5)
            Ajouter(r, new Anomalie { Cible = nom, Categorie = Categories.EntraID, Objet = "(locataire)", Criticite = Criticites.Eleve, Score = 40,
                Raisons = $"{nbAdminsGeneraux} administrateurs généraux permanents : Microsoft recommande moins de 5, les autres rôles suffisent au quotidien" });
        else if (nbAdminsGeneraux == 1)
            Ajouter(r, new Anomalie { Cible = nom, Categorie = Categories.EntraID, Objet = "(locataire)", Criticite = Criticites.Moyen, Score = 20,
                Raisons = "Un seul administrateur général : prévoyez un second compte d'urgence (protégé par clé FIDO2), sinon la perte de ce compte bloque le locataire" });

        r.Messages.Add($"« {nom} » (Entra ID) : {r.Mesure.Anomalies} anomalie(s) sur {r.Mesure.Total} comptes, {admins.Count} compte(s) d'administration.");
        return r;
    }

    /// <summary>
    /// Type de chaque boite aux lettres (mailboxSettings/userPurpose), par lots $batch de 20. null = droit absent ;
    /// un compte sans boite n'apparait pas. Les reponses 429 sont rejouees apres le delai demande.
    /// </summary>
    private async Task<Dictionary<string, string>?> TypesBoiteAsync(HttpClient g, List<string> ids, CancellationToken ct)
    {
        var resultat = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var refus = 0; var reponses = 0;
        for (var debut = 0; debut < ids.Count; debut += 20)
        {
            var lot = ids.Skip(debut).Take(20).ToList();
            for (var essai = 0; essai < 4 && lot.Count > 0; essai++)
            {
                var corps = new JsonObject { ["requests"] = new JsonArray(lot.Select((id, i) => (JsonNode)new JsonObject
                    { ["id"] = i.ToString(), ["method"] = "GET", ["url"] = $"/users/{id}/mailboxSettings?$select=userPurpose" }).ToArray()) };
                using var rep = await g.PostAsync(Graph + "/$batch", new StringContent(corps.ToJsonString(), System.Text.Encoding.UTF8, "application/json"), ct);
                if (rep.StatusCode == HttpStatusCode.TooManyRequests) { await Task.Delay(Attente(rep.Headers.RetryAfter?.Delta), ct); continue; }
                if (!rep.IsSuccessStatusCode) throw new Refus(rep.StatusCode, Court(await rep.Content.ReadAsStringAsync(ct)));
                var json = JsonNode.Parse(await rep.Content.ReadAsStringAsync(ct));
                var rejouer = new List<string>(); var delai = TimeSpan.Zero;
                foreach (var x in json?["responses"]?.AsArray() ?? new JsonArray())
                {
                    if (!int.TryParse((string?)x?["id"], out var i) || i < 0 || i >= lot.Count) continue;
                    var statut = (int?)x!["status"] ?? 0;
                    if (statut == 429)
                    {
                        rejouer.Add(lot[i]);
                        if (int.TryParse((string?)x["headers"]?["Retry-After"], out var sec)) delai = TimeSpan.FromSeconds(Math.Max(delai.TotalSeconds, sec));
                        continue;
                    }
                    reponses++;
                    if (statut == 403) { refus++; continue; }
                    if (statut != 200) continue; // 404 / 400 : compte sans boite aux lettres
                    var up = x["body"]?["userPurpose"];
                    var v = up is JsonValue ? (string?)up : (string?)up?["value"];
                    if (!string.IsNullOrEmpty(v)) resultat[lot[i]] = v;
                }
                lot = rejouer;
                if (lot.Count > 0) await Task.Delay(Attente(delai), ct);
            }
            // Droit absent : toutes les premieres reponses sont refusees, inutile de continuer.
            if (reponses > 0 && refus == reponses && debut == 0) return null;
        }
        return reponses > 0 && refus == reponses ? null : resultat;
    }

    private static TimeSpan Attente(TimeSpan? demande) => demande is { } d && d > TimeSpan.Zero ? (d > TimeSpan.FromSeconds(60) ? TimeSpan.FromSeconds(60) : d) : TimeSpan.FromSeconds(5);

    private static void Ajouter(Resultat r, Anomalie a) { r.Anomalies.Add(a); Compter(r.Mesure, a.Criticite); }

    private static void Compter(Mesure m, string criticite)
    {
        if (!Criticites.EstAnomalie(criticite)) return;
        m.Anomalies++;
        switch (criticite)
        {
            case Criticites.Critique: m.Critique++; break;
            case Criticites.Eleve: m.Eleve++; break;
            case Criticites.Moyen: m.Moyen++; break;
            case Criticites.ANettoyer: m.ANettoyer++; break;
        }
    }

    private static DateTime? Date(JsonNode? n) => n is not null && DateTime.TryParse((string?)n, System.Globalization.CultureInfo.InvariantCulture,
        System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    /// <summary>Regles a points modifiables (Criticites > Criticite Entra ID), avec leur valeur par defaut.</summary>
    public static readonly IReadOnlyList<(string Cle, string Libelle, int Defaut)> ReglesPoints = new[]
    {
        ("sansMfa", "Compte sans aucune méthode MFA enregistrée (hors administrateurs)", 35),
        ("mfaFaibleAdmin", "Administrateur protégé seulement par SMS, appel ou courriel", 35),
        ("mfaFaible", "Utilisateur limité au SMS, à l'appel ou au courriel", 15),
        ("admin", "Rôle d'administration permanent", 10),
        ("adminSynchronise", "Administrateur synchronisé depuis l'AD local", 35),
        ("obsolete", "Compte obsolète (aucune connexion récente)", 30),
        ("inactif", "Compte inactif", 15),
        ("jamais", "Jamais connecté depuis la création", 25),
        ("adminDormant", "Compte d'administration dormant (en plus du point précédent)", 20),
        ("invitation", "Invitation jamais acceptée depuis plus de 30 jours", 20),
        ("desactiveAD", "Compte désactivé dans l'AD local mais actif dans Entra ID", 40),
        ("mdpJamais", "Mot de passe qui n'expire jamais (comptes cloud)", 5),
        ("mdpAncien", "Mot de passe non renouvelé depuis un an (comptes cloud)", 5),
        ("boiteOuverte", "Boîte partagée, salle ou équipement avec connexion autorisée", 25),
        ("boiteConnexions", "Connexions directes récentes à une boîte partagée (en plus)", 20),
        ("desactiveLicence", "Connexion bloquée mais toujours sous licence", 20),
    };

    public static int Points(Parametres? p, string cle)
        => p is not null && p.PointsEntra.TryGetValue(cle, out var v) ? v : ReglesPoints.First(x => x.Cle == cle).Defaut;

    public static string CriticiteDe(int score, Parametres? p)
    {
        var (cr, el, mo) = p is null ? (60, 35, 15) : (p.EntraSeuilCritique, p.EntraSeuilEleve, p.EntraSeuilMoyen);
        return cr > 0 && score >= cr ? Criticites.Critique : el > 0 && score >= el ? Criticites.Eleve : mo > 0 && score >= mo ? Criticites.Moyen : Criticites.Faible;
    }

    /// <summary>
    /// Regles d'un compte Entra ID (fonction pure). Le MFA et l'exposition des administrateurs pesent le plus ;
    /// l'anciennete du mot de passe pese peu (le MFA protege davantage). Seuils : 60 CRITIQUE, 35 ELEVE, 15 MOYEN.
    /// </summary>
    public static Regles.Evaluation Evaluer(CompteEntra c, bool? desactiveAD, DateTime maintenant, Parametres? p = null)
    {
        var r = new List<string>();
        var ressource = EstRessource(c);
        if (!c.Actif)
        {
            if (c.Privilegie) return new(25, Criticites.ANettoyer, new[] { "Compte désactivé mais toujours titulaire d'un rôle d'administration" });
            // Boite partagee ou salle connexion bloquee : configuration recommandee (une licence peut etre legitime : archive, plus de 50 Go).
            if (ressource) return new(0, Criticites.Info, new[] { "Boîte sans titulaire, connexion bloquée (recommandé)" });
            if (c.Licencie) { var pl = Points(p, "desactiveLicence"); return new(pl, CriticiteDe(pl, p), new[] { "Compte désactivé mais toujours sous licence" }); }
            return new(0, Criticites.Info, new[] { "Compte désactivé" });
        }
        var score = 0;
        var force = false;
        if (ressource && !c.Privilegie)
        {
            // Boite partagee, salle ou equipement : on y accede par delegation, la connexion directe doit etre bloquee.
            // Ni MFA ni dormance : personne n'est cense s'y connecter.
            var rs = new List<string> { "Boîte sans titulaire (partagée, salle ou équipement) avec connexion autorisée : bloquez la connexion, l'accès se fait par délégation" };
            var sc = Points(p, "boiteOuverte");
            if (c.DerniereConnexion is { } dcr && (maintenant - dcr).TotalDays <= 90) { sc += Points(p, "boiteConnexions"); rs.Add("Connexions directes récentes : mot de passe probablement partagé entre plusieurs personnes"); }
            if (desactiveAD == true) { sc += Points(p, "desactiveAD"); rs.Add("Compte désactivé dans l'AD local mais toujours actif dans Entra ID (synchronisation à vérifier)"); }
            sc = Math.Min(sc, 100);
            return new(sc, CriticiteDe(sc, p), rs);
        }
        var faible = c.MethodesMfa.Count > 0 && c.MethodesMfa.All(MethodesFaibles.Contains);
        if (c.Invite && c.Privilegie) { score += 60; force = true; r.Add("Invité titulaire d'un rôle d'administration"); }
        else if (c.Privilegie)
        {
            score += Points(p, "admin"); // raison ajoutee en fin de liste : les facteurs aggravants s'affichent d'abord
            if (c.Synchronise) { score += Points(p, "adminSynchronise"); r.Add("Administrateur synchronisé depuis l'AD local : un AD compromis donne accès au cloud (utilisez un compte cloud dédié)"); }
        }
        if (c.MfaEnregistre == false)
        {
            if (c.Privilegie) { score += 60; force = true; r.Add("Administrateur sans aucune méthode MFA enregistrée"); }
            else if (!c.Invite) { score += Points(p, "sansMfa"); r.Add("Aucune méthode MFA enregistrée"); }
        }
        else if (c.MfaEnregistre == true && faible)
        {
            if (c.Privilegie) { score += Points(p, "mfaFaibleAdmin"); r.Add("Administrateur protégé seulement par SMS, appel ou courriel (méthodes contournables)"); }
            else { score += Points(p, "mfaFaible"); r.Add("MFA limité au SMS, à l'appel ou au courriel"); }
        }
        switch (c.Usage)
        {
            case "Obsolete": score += Points(p, "obsolete"); r.Add("Compte obsolète (aucune connexion récente)"); break;
            case "Inactif": score += Points(p, "inactif"); r.Add("Compte inactif"); break;
            case "Jamais utilise": score += Points(p, "jamais"); r.Add("Jamais connecté depuis la création"); break;
        }
        if (c.Privilegie && c.Usage is "Obsolete" or "Jamais utilise") { score += Points(p, "adminDormant"); r.Add("Compte d'administration dormant : surface d'attaque probablement oubliée"); }
        if (c.Invite && string.Equals(c.EtatInvitation, "PendingAcceptance", StringComparison.OrdinalIgnoreCase) && c.Cree is { } cree && (maintenant - cree).TotalDays > 30)
        { score += Points(p, "invitation"); r.Add("Invitation jamais acceptée depuis plus de 30 jours"); }
        if (desactiveAD == true) { score += Points(p, "desactiveAD"); r.Add("Compte désactivé dans l'AD local mais toujours actif dans Entra ID (synchronisation à vérifier)"); }
        if (!c.Synchronise && !c.Invite)
        {
            if (c.MdpNExpireJamais) { score += Points(p, "mdpJamais"); r.Add("Mot de passe configuré pour ne jamais expirer"); }
            if (c.MdpChange is { } mc && (maintenant - mc).TotalDays >= 365) { score += Points(p, "mdpAncien"); r.Add($"Mot de passe non renouvelé depuis {(int)(maintenant - mc).TotalDays} jours"); }
        }
        if (c.Privilegie && !c.Invite) r.Add("Rôle d'administration permanent");
        if (c.Urgence) r.Add("Compte d'urgence déclaré : jamais signalé comme dormant");
        score = Math.Min(score, 100);
        var crit = force ? Criticites.Critique : CriticiteDe(score, p);
        return new(score, crit, r);
    }
}
