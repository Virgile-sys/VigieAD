using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(o =>
{
    o.AddServerHeader = false;
    o.Limits.MaxRequestBodySize = 10 * 1024 * 1024;
});

// ---------- Stockage local (portable : tout est sous le dossier d'installation)
var chemins = new CheminsApplication(builder.Environment, builder.Configuration);
var db = new BaseDonnees(chemins);
builder.Services.AddSingleton(chemins);
builder.Services.AddSingleton(db);

var dp = builder.Services.AddDataProtection()
    .SetApplicationName("AuditPlateforme")
    .PersistKeysToFileSystem(new DirectoryInfo(chemins.Cles));
if (OperatingSystem.IsWindows())
    dp.ProtectKeysWithDpapi(protectToLocalMachine: true);

var parametres = db.LireParametres();
Traducteur.LangueServeur = parametres.LangueDefaut;
var modeConfiguration = parametres.AdminSecoursEmpreinte is null || File.Exists(chemins.FichierReconfiguration);
var etat = new EtatPlateforme(modeConfiguration,
    !modeConfiguration && parametres.ConfigurationInitialeTerminee && !string.IsNullOrEmpty(parametres.EntraClientId));
builder.Services.AddSingleton(etat);

builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<ProtecteurSecrets>();
builder.Services.AddSingleton<Journal>();
builder.Services.AddSingleton<ActivationEntra>();
builder.Services.AddSingleton<Sauvegarde>();
builder.Services.AddSingleton<EnvoiMail>();
builder.Services.AddSingleton<CertificatClient>();
builder.Services.AddSingleton<TestAccesAD>();
builder.Services.AddSingleton<TestAccesServeur>();
builder.Services.AddSingleton<EnregistrementEntra>();
builder.Services.AddSingleton<GestionRoles>();
builder.Services.AddSingleton<InscriptionAuditEntra>();
builder.Services.AddSingleton<AutorisationExchange>();
builder.Services.AddSingleton<AuditPlateforme.Web.Services.Audit.CollecteEntra>();
builder.Services.AddSingleton<Traducteur>();
builder.Services.AddSingleton<CertificatHttps>();
builder.Services.AddSingleton<CompteSecours>();
builder.Services.AddSingleton<AuditPlateforme.Web.Services.Audit.AgentsNtfs>();
builder.Services.AddSingleton<AuditPlateforme.Web.Services.Audit.Rapports>();
builder.Services.AddSingleton<AuditPlateforme.Web.Services.Audit.MoteurAudit>();
builder.Services.AddHostedService<AuditPlateforme.Web.Services.Audit.Planificateur>();
builder.Services.AddSingleton<AuditPlateforme.Web.Services.ExportLogs>();
builder.Services.AddHostedService(s => s.GetRequiredService<AuditPlateforme.Web.Services.ExportLogs>());
builder.Services.AddHttpClient("entra", c => c.Timeout = TimeSpan.FromSeconds(30));

// ---------- Authentification
var auth = builder.Services.AddAuthentication(o =>
{
    // Defi : page /Connexion (Microsoft pour les collegues, compte Admin de secours depuis le serveur).
    o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
})
.AddCookie(o =>
{
    // Nom change en v0.3 : les sessions ouvertes avant l'arrivee des roles sont ignorees (reconnexion).
    o.Cookie.Name = "__Host-AuditPlateforme-v3";
    o.Cookie.HttpOnly = true;
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.Cookie.Path = "/";
    // Un role retire s'applique au plus tard 2 heures apres (la reconnexion Microsoft est transparente).
    o.ExpireTimeSpan = TimeSpan.FromHours(2);
    o.SlidingExpiration = true;
    o.AccessDeniedPath = "/AccesRefuse";
    o.LoginPath = "/Connexion";
    o.ReturnUrlParameter = "retour";
    // Connexion Microsoft retiree : les sessions Microsoft deja ouvertes sont refusees immediatement.
    o.Events.OnValidatePrincipal = ctx =>
    {
        var etatCourant = ctx.HttpContext.RequestServices.GetRequiredService<EtatPlateforme>();
        if (ctx.Principal is { } pr && !pr.HasClaim(CompteSecours.ClaimMode, CompteSecours.ModeSecours) && !etatCourant.EntraActif)
            ctx.RejectPrincipal();
        // Compte de secours : utilisable depuis le serveur uniquement, meme avec un cookie copie ailleurs.
        else if (ctx.Principal is { } ps && ps.HasClaim(CompteSecours.ClaimMode, CompteSecours.ModeSecours) && !Valider.EstLocal(ctx.HttpContext))
            ctx.RejectPrincipal();
        return Task.CompletedTask;
    };
});

// Toujours enregistre ; le schema n'est actif que si la connexion Microsoft est configuree
// (retire au demarrage sinon, ajoute a la volee par ActivationEntra).
auth.AddOpenIdConnect();
builder.Services.AddSingleton<IConfigureOptions<OpenIdConnectOptions>, ConfigurationOidc>();

builder.Services.AddAuthorization(o =>
{
    // Tout est protege par defaut ; les rares pages publiques le declarent explicitement.
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser()
            .RequireClaim(RolesPlateforme.Claim, RolesPlateforme.Lecteur, RolesPlateforme.Administrateur).Build();
    o.AddPolicy(RolesPlateforme.PolitiqueAdministrateur, b => b.RequireAuthenticatedUser()
        .RequireClaim(RolesPlateforme.Claim, RolesPlateforme.Administrateur));
});

builder.Services.AddAntiforgery(o =>
{
    o.Cookie.Name = "__Host-AuditPlateforme-Csrf";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Strict;
});

builder.Services.AddRazorPages(o =>
    {
        // Configuration, roles et journal : administrateurs uniquement. Le reste : lecteurs et administrateurs.
        // Toujours appliquees : en mode configuration, la garde ne laisse de toute facon passer que /Setup.
        o.Conventions.AuthorizeFolder("/Configuration", RolesPlateforme.PolitiqueAdministrateur);
        o.Conventions.AuthorizePage("/Journal", RolesPlateforme.PolitiqueAdministrateur);
        o.Conventions.AuthorizeFolder("/Journal", RolesPlateforme.PolitiqueAdministrateur);
    })
    // Les saisies sont validees explicitement dans chaque page (liste blanche).
    .AddMvcOptions(o =>
    {
        o.SuppressImplicitRequiredAttributeForNonNullableReferenceTypes = true;
        o.Filters.Add<TraductionValidation>();
    });
builder.Services.AddHsts(o => { o.MaxAge = TimeSpan.FromDays(365); o.IncludeSubDomains = false; });

builder.Services.Configure<RequestLocalizationOptions>(o =>
{
    var cultures = Traducteur.Langues.Select(l => new System.Globalization.CultureInfo(l)).ToList();
    o.DefaultRequestCulture = new Microsoft.AspNetCore.Localization.RequestCulture("en");
    o.SupportedCultures = cultures;
    o.SupportedUICultures = cultures;
    // Choix de l'utilisateur (cookie), sinon langue par defaut de la plateforme (Parametres) : jamais celle du navigateur.
    o.RequestCultureProviders = new List<Microsoft.AspNetCore.Localization.IRequestCultureProvider>
    {
        new Microsoft.AspNetCore.Localization.CookieRequestCultureProvider { CookieName = Traducteur.Cookie },
        new Microsoft.AspNetCore.Localization.CustomRequestCultureProvider(_ =>
            Task.FromResult<Microsoft.AspNetCore.Localization.ProviderCultureResult?>(new(Traducteur.LangueServeur))),
    };
});

// Agents : limite de debit par adresse IP (inscription et envois), avant toute lecture du corps.
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("agent", ctx => System.Threading.RateLimiting.RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "inconnu",
        _ => new System.Threading.RateLimiting.FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
});
builder.Services.AddHostedService<AuditPlateforme.Web.Services.SauvegardeBase>();

var app = builder.Build();
app.Services.GetRequiredService<ActivationEntra>().Appliquer();
// Controleurs saisis en nom court (avant v0.6.2) : completes une fois pour toutes par le nom du domaine.
foreach (var dom in db.Domaines.FindAll().Where(x => !x.ControleurDomaine.Contains('.')).ToList())
{
    dom.ControleurDomaine = AuditPlateforme.Web.Services.Audit.Annuaire.NomControleur(dom);
    db.Domaines.Update(dom);
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}
app.UseMiddleware<FiltreHotes>();
app.UseMiddleware<EnTetesSecurite>();
app.UseRequestLocalization();
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseMiddleware<GardeModeConfiguration>();
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapRazorPages();

// ---------- Agents de scan NTFS (serveurs de fichiers) : authentifies par code a usage unique puis par signature HMAC.
var apiAgent = app.MapGroup("/api/agent").AllowAnonymous().DisableAntiforgery().RequireRateLimiting("agent");
apiAgent.MapGet("/ping", () => Results.Text("ok"));
apiAgent.MapPost("/inscription", async (HttpContext ctx, AuditPlateforme.Web.Services.Audit.AgentsNtfs agents) =>
{
    if (ctx.Request.ContentLength is null or > 4096) return Results.StatusCode(413);
    using var doc = await System.Text.Json.JsonDocument.ParseAsync(ctx.Request.Body);
    string? Lire(string n) => doc.RootElement.TryGetProperty(n, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String ? v.GetString() : null;
    var (cle, refus) = agents.Inscrire(Lire("serveur"), Lire("code"), Lire("machine"));
    return refus is null ? Results.Json(new { cle }) : Results.Text(refus.Message, statusCode: refus.Statut);
});
AuditPlateforme.Web.Services.Audit.AgentsNtfs.Requete RequeteAgent(HttpContext ctx) => new(ctx.Request.Headers["X-Agent-Serveur"],
    ctx.Request.Headers["X-Agent-Horodatage"], ctx.Request.Headers["X-Agent-Nonce"].FirstOrDefault(), ctx.Request.Headers["X-Agent-Signature"]);
IResult ReponseAgent(HttpContext ctx, (string? Reponse, string? Signature, AuditPlateforme.Web.Services.Audit.AgentsNtfs.Refus? Refus) r, string type)
{
    if (r.Refus is { } refus) return Results.Text(refus.Message, statusCode: refus.Statut);
    if (r.Signature is not null) ctx.Response.Headers["X-Plateforme-Signature"] = r.Signature;
    return Results.Text(r.Reponse ?? "", type, System.Text.Encoding.UTF8);
}
apiAgent.MapPost("/consigne", async (HttpContext ctx, AuditPlateforme.Web.Services.Audit.AgentsNtfs agents) =>
{
    // Sondage toutes les 5 minutes : petit corps, reponse signee (ordre de scan + configuration simple).
    if (ctx.Request.ContentLength is null or > 16384) return Results.StatusCode(413);
    var q = RequeteAgent(ctx);
    if (q.Nonce is null || agents.PreControler(q) is { } avant) return Results.Text(AuditPlateforme.Web.Services.Audit.AgentsNtfs.NonAutorise.Message, statusCode: 401);
    using var ms = new MemoryStream();
    await ctx.Request.Body.CopyToAsync(ms);
    return ReponseAgent(ctx, agents.Consigne(q, ms.ToArray()), "application/json");
});
apiAgent.MapPost("/resultat", async (HttpContext ctx, AuditPlateforme.Web.Services.Audit.AgentsNtfs agents) =>
{
    // 10 Mo, comme la limite IIS du site (web.config) : l'agent 1.1.3+ envoie ses resultats compresses (gzip).
    const int Max = 10 * 1024 * 1024;
    if (ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } f) f.MaxRequestBodySize = Max;
    if (ctx.Request.ContentLength is null or > Max) return Results.StatusCode(413);
    // Agent connu, horodatage frais et nonce inedit : verifie avant de lire le corps (jusqu'a 10 Mo).
    var q = RequeteAgent(ctx);
    if (agents.PreControler(q) is { } avant) return Results.Text(avant.Message, statusCode: avant.Statut);
    using var ms = new MemoryStream();
    await ctx.Request.Body.CopyToAsync(ms);
    var gzip = string.Equals(ctx.Request.Headers.ContentEncoding.ToString(), "gzip", StringComparison.OrdinalIgnoreCase);
    return ReponseAgent(ctx, agents.Recevoir(q, ms.ToArray(), gzip), "text/plain");
});

app.Logger.LogInformation(Traducteur.Log("VigieAD demarree. Donnees : {Dossier}. Mode configuration : {Mode}"),
    chemins.Donnees, etat.ModeConfiguration);

app.Run();
