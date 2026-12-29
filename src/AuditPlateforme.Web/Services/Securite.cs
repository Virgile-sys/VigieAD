using AuditPlateforme.Web.Data;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace AuditPlateforme.Web.Services;

/// <summary>En-tetes de securite HTTP appliques a toutes les reponses.</summary>
/// <summary>
/// Filtrage de l'en-tete Host (remplace AllowedHosts, fige dans appsettings) : adresse du site (Parametres), noms du serveur
/// et boucle locale. Tant que l'adresse n'est pas renseignee (installation initiale sur https://localhost/), tout est accepte.
/// </summary>
public sealed class FiltreHotes
{
    private readonly RequestDelegate _next;
    private static readonly string[] Locaux = { "localhost", "127.0.0.1", "[::1]", "::1" };
    private static readonly Lazy<string[]> NomsServeur = new(() =>
    {
        var noms = new List<string> { Environment.MachineName };
        try
        {
            var dom = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().DomainName;
            if (!string.IsNullOrEmpty(dom)) noms.Add(Environment.MachineName + "." + dom);
        }
        catch (System.Net.NetworkInformation.NetworkInformationException) { }
        return noms.ToArray();
    });
    public FiltreHotes(RequestDelegate next) => _next = next;

    public Task InvokeAsync(HttpContext ctx, BaseDonnees db)
    {
        var p = db.LireParametres();
        var adresse = p.AdresseSite;
        if (string.IsNullOrEmpty(adresse)) return _next(ctx);
        var hote = ctx.Request.Host.Host;
        var attendu = adresse.Split(':')[0];
        if (string.Equals(hote, attendu, StringComparison.OrdinalIgnoreCase)
            || Locaux.Contains(hote, StringComparer.OrdinalIgnoreCase)
            || NomsServeur.Value.Contains(hote, StringComparer.OrdinalIgnoreCase)
            || p.CertNoms.Contains(hote, StringComparer.OrdinalIgnoreCase))
            return _next(ctx);
        ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
        ctx.Response.ContentType = "text/plain; charset=utf-8";
        return ctx.Response.WriteAsync(string.Format(Traducteur.Serveur("Nom d'hôte non autorisé. Utilisez l'adresse du site : {0}"), "https://" + adresse + "/"));
    }
}

public sealed class EnTetesSecurite
{
    private readonly RequestDelegate _next;
    public EnTetesSecurite(RequestDelegate next) => _next = next;

    public Task Invoke(HttpContext ctx)
    {
        ctx.Response.OnStarting(() =>
        {
            var h = ctx.Response.Headers;
            h["X-Content-Type-Options"] = "nosniff";
            h["X-Frame-Options"] = "DENY";
            h["Referrer-Policy"] = "no-referrer";
            h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
            h["Cross-Origin-Opener-Policy"] = "same-origin";
            h["Cross-Origin-Resource-Policy"] = "same-origin";
            // Aucun script ni style en ligne, aucune ressource externe (pas de CDN).
            h["Content-Security-Policy"] =
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
                "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; " +
                "frame-ancestors 'none'; form-action 'self' https://login.microsoftonline.com";
            // Les pages contiennent des donnees sensibles : pas de cache navigateur ni proxy.
            if (!ctx.Request.Path.StartsWithSegments("/css") && !ctx.Request.Path.StartsWithSegments("/js"))
                h["Cache-Control"] = "no-store";
            h.Remove("Server");
            h.Remove("X-Powered-By");
            return Task.CompletedTask;
        });
        return _next(ctx);
    }
}

/// <summary>
/// Tant que la configuration initiale n'est pas faite, seul l'assistant est accessible,
/// et uniquement depuis le serveur lui-meme (localhost).
/// </summary>
public sealed class GardeModeConfiguration
{
    private readonly RequestDelegate _next;
    public GardeModeConfiguration(RequestDelegate next) => _next = next;

    public Task Invoke(HttpContext ctx, EtatPlateforme etat)
    {
        if (!etat.ModeConfiguration) return _next(ctx);

        var chemin = ctx.Request.Path;
        if (chemin.StartsWithSegments("/css") || chemin.StartsWithSegments("/js") || chemin == "/favicon.ico"
            || chemin.StartsWithSegments("/NonConfigure") || chemin.StartsWithSegments("/Langue"))
            return _next(ctx);

        if (Valider.EstLocal(ctx))
        {
            if (chemin.StartsWithSegments("/Setup")) return _next(ctx);
            ctx.Response.Redirect("/Setup");
            return Task.CompletedTask;
        }
        ctx.Response.Redirect("/NonConfigure");
        return Task.CompletedTask;
    }
}

/// <summary>Configure la connexion Microsoft (OpenID Connect) a partir des parametres en base.</summary>
public sealed class ConfigurationOidc : IConfigureNamedOptions<OpenIdConnectOptions>
{
    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly CertificatClient _certificats;

    public ConfigurationOidc(BaseDonnees db, ProtecteurSecrets secrets, CertificatClient certificats)
    { _db = db; _secrets = secrets; _certificats = certificats; }

    public void Configure(OpenIdConnectOptions o) => Configure(Options.DefaultName, o);

    public void Configure(string? name, OpenIdConnectOptions o)
    {
        if (name != OpenIdConnectDefaults.AuthenticationScheme) return;
        var p = _db.LireParametres();

        // Locataire explicite (GUID) : jamais "common", qui accepterait n'importe quel compte Microsoft.
        o.Authority = $"https://login.microsoftonline.com/{p.EntraTenantId}/v2.0";
        o.ClientId = p.EntraClientId;
        // Certificat (private_key_jwt) de preference ; secret client seulement en mode manuel.
        var certificat = _certificats.Lire(p.EntraCertificatProtege);
        if (certificat is not null)
        {
            var tenant = p.EntraTenantId;
            var client = p.EntraClientId;
            o.ClientSecret = null;
            o.Events.OnAuthorizationCodeReceived = ctx =>
            {
                ctx.TokenEndpointRequest!.ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
                ctx.TokenEndpointRequest.ClientAssertion = CertificatClient.CreerAssertion(certificat, tenant, client);
                return Task.CompletedTask;
            };
        }
        else
        {
            o.ClientSecret = _secrets.Lire(p.EntraClientSecretProtege);
        }
        o.ResponseType = OpenIdConnectResponseType.Code;
        o.UsePkce = true;
        o.SaveTokens = false;
        o.MapInboundClaims = false;
        o.Scope.Clear();
        o.Scope.Add("openid");
        o.Scope.Add("profile");
        o.TokenValidationParameters.NameClaimType = "name";
        o.TokenValidationParameters.ValidateIssuer = true;
        o.CallbackPath = "/signin-oidc";
        o.SignedOutCallbackPath = "/signout-callback-oidc";
        o.SignedOutRedirectUri = "/Deconnecte";

        var groupe = p.GroupeAutoriseId;
        o.Events.OnTokenValidated = ctx =>
        {
            var principal = ctx.Principal!;
            var journal = ctx.HttpContext.RequestServices.GetRequiredService<Journal>();
            var compte = principal.FindFirst("preferred_username")?.Value ?? principal.FindFirst("name")?.Value ?? "(compte Microsoft)";
            void Refus(string raison)
            {
                // Identite connue (jeton valide) mais acces refuse : trace pour reperer les tentatives.
                journal.Ecrire("Connexion Microsoft refusée", raison switch
                {
                    "sans-role" => "Aucun rôle VigieAD attribué dans Entra ID",
                    "trop-de-groupes" => "Trop de groupes dans le jeton",
                    _ => "Hors du groupe autorisé",
                }, compte);
                ctx.Fail(raison);
            }
            // Relu a chaque connexion : l'activation des roles s'applique sans redemarrage.
            var actuels = ctx.HttpContext.RequestServices.GetRequiredService<BaseDonnees>().LireParametres();
            string? role;
            if (actuels.RolesActifs)
            {
                var roles = principal.FindAll("roles").Select(c => c.Value).ToHashSet(StringComparer.Ordinal);
                role = roles.Contains(RolesPlateforme.ValeurAdministrateur) ? RolesPlateforme.Administrateur
                     : roles.Contains(RolesPlateforme.ValeurLecteur) ? RolesPlateforme.Lecteur : null;
                if (role is null) { Refus("sans-role"); return Task.CompletedTask; }
            }
            else
            {
                // Avant activation des roles : controle du groupe autorise, et seuls ses membres sont administrateurs.
                // Sans groupe configure (ancienne configuration), jamais administrateur : lecteur uniquement.
                if (!string.IsNullOrEmpty(groupe)
                    && !principal.FindAll("groups").Any(c => string.Equals(c.Value, groupe, StringComparison.OrdinalIgnoreCase)))
                {
                    var trop = principal.HasClaim(c => c.Type is "hasgroups" or "_claim_names");
                    Refus(trop ? "trop-de-groupes" : "hors-groupe");
                    return Task.CompletedTask;
                }
                role = string.IsNullOrEmpty(groupe) ? RolesPlateforme.Lecteur : RolesPlateforme.Administrateur;
            }
            ((System.Security.Claims.ClaimsIdentity)principal.Identity!).AddClaim(new System.Security.Claims.Claim(RolesPlateforme.Claim, role));
            journal.Ecrire("Connexion Microsoft", role, compte);
            return Task.CompletedTask;
        };
        o.Events.OnRemoteFailure = ctx =>
        {
            var raison = ctx.Failure?.Message switch
            {
                "trop-de-groupes" => "trop-de-groupes",
                "hors-groupe" => "hors-groupe",
                "sans-role" => "sans-role",
                _ => "echec",
            };
            ctx.HttpContext.RequestServices.GetRequiredService<ILogger<ConfigurationOidc>>()
                .LogWarning(ctx.Failure, Traducteur.Log("Echec de connexion Microsoft ({Raison})"), raison);
            ctx.Response.Redirect("/AccesRefuse?raison=" + raison);
            ctx.HandleResponse();
            return Task.CompletedTask;
        };
    }
}
