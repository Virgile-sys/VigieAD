using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Suivi;

/// <summary>
/// Onglet « Export logs » : envoi du journal vers Graylog (GELF) et/ou un serveur Syslog.
/// Administrateurs uniquement (AuthorizeFolder("/Journal")). Desactive par defaut, chiffre par defaut.
/// La valeur de l'en-tete d'authentification est chiffree en base et jamais renvoyee au navigateur.
/// </summary>
public class ExportLogsModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly Services.Journal _journal;
    private readonly ExportLogs _export;
    private readonly ILogger<ExportLogsModel> _log;

    public ExportLogsModel(BaseDonnees db, ProtecteurSecrets secrets, Services.Journal journal, ExportLogs export, ILogger<ExportLogsModel> log)
    { _db = db; _secrets = secrets; _journal = journal; _export = export; _log = log; }

    public sealed record Vue(DestinationLogs Reglages, EtatExportLogs Etat, int EnAttente, bool EnTeteEnregistre);
    public Dictionary<string, Vue> Vues { get; } = new();

    // Saisie (une carte a la fois).
    [BindProperty] public string Id { get; set; } = "";
    [BindProperty] public bool Active { get; set; }
    [BindProperty] public string? Hote { get; set; }
    [BindProperty] public int Port { get; set; }
    [BindProperty] public string? Transport { get; set; }
    [BindProperty] public string? EnTeteNom { get; set; }
    [BindProperty] public string? EnTeteValeur { get; set; }
    [BindProperty] public string? Empreinte { get; set; }
    [BindProperty] public int Facilite { get; set; } = 13;
    [BindProperty] public bool ConfirmerNonChiffre { get; set; }

    public string? Resultat { get; private set; }
    public string? ResultatId { get; private set; }
    public bool ResultatSucces { get; private set; }

    public static readonly string[] Formats = { DestinationLogs.Gelf, DestinationLogs.Syslog };

    public void OnGet() => Charger();

    private void Charger()
    {
        foreach (var id in Formats)
        {
            var d = _db.LireDestinationLogs(id) ?? Defaut(id);
            var s = _db.EtatsExport.FindById(id) ?? new EtatExportLogs { Id = id };
            s.DerniereErreur ??= "";
            var n = d.Active ? _db.LogsEnAttente.Count(x => x.Reste.Contains(id)) : 0;
            Vues[id] = new Vue(d, s, n, !string.IsNullOrEmpty(d.EnTeteValeurProtegee));
        }
    }

    public static DestinationLogs Defaut(string id)
    {
        var t = id == DestinationLogs.Gelf ? DestinationLogs.Https : DestinationLogs.TcpTls;
        return new DestinationLogs { Id = id, Transport = t, Port = DestinationLogs.PortDefaut(id, t) };
    }

    /// <summary>Construit la destination saisie et la valeur d'en-tete a utiliser. Renvoie un message d'erreur, ou null.</summary>
    private string? Saisie(DestinationLogs? actuelle, out DestinationLogs d, out string? valeur, out bool nouvelleValeur)
    {
        d = new DestinationLogs
        {
            Id = Id, Active = Active, Hote = (Hote ?? "").Trim().TrimEnd('.').ToLowerInvariant(), Port = Port, Transport = Transport ?? "",
            EnTeteNom = (EnTeteNom ?? "").Trim(), Empreinte = ReglesExportLogs.NormaliserEmpreinte(Empreinte),
            Facilite = Id == DestinationLogs.Syslog ? Facilite : 13,
        };
        valeur = null; nouvelleValeur = false;
        if (ReglesExportLogs.Erreur(d) is { } e) return e;
        if (!d.Chiffre && !ConfirmerNonChiffre) return "Mode non chiffré : cochez la confirmation pour l'accepter.";
        if (d.EnTeteNom == "") return null;
        var saisie = EnTeteValeur ?? "";
        if (saisie != "")
        {
            if (!ReglesExportLogs.ValeurEnTeteValide(saisie)) return "Valeur d'en-tête invalide (2048 caractères au plus, sans caractère de contrôle).";
            valeur = saisie; nouvelleValeur = true;
            d.EnTeteValeurProtegee = _secrets.Proteger(saisie);
            return null;
        }
        // Valeur conservee : seulement vers la meme destination, pour qu'elle ne parte jamais vers un autre serveur.
        if (actuelle is null || string.IsNullOrEmpty(actuelle.EnTeteValeurProtegee)) return "Saisissez la valeur de l'en-tête.";
        if (actuelle.Hote != d.Hote || actuelle.Port != d.Port || actuelle.Transport != d.Transport || actuelle.EnTeteNom != d.EnTeteNom)
            return "Adresse, port, mode ou nom d'en-tête modifié : saisissez à nouveau la valeur de l'en-tête.";
        valeur = _secrets.Lire(actuelle.EnTeteValeurProtegee);
        d.EnTeteValeurProtegee = actuelle.EnTeteValeurProtegee;
        return null;
    }

    private static string Decrire(DestinationLogs d)
        => $"Format « {d.Id.ToUpperInvariant()} », adresse « {d.Hote} », port {d.Port}, mode « {d.Transport} »";

    public IActionResult OnPostEnregistrer()
    {
        if (!Formats.Contains(Id)) return BadRequest();
        var actuelle = _db.LireDestinationLogs(Id);
        // Desactivation : les autres champs ne sont pas exiges.
        if (!Active)
        {
            if (actuelle is { Active: true })
            {
                // Destination arretee et retiree de la file, puis l'entree de desactivation lui est remise directement
                // (une seule fois : elle n'est plus dans la file de cette destination, les autres la recoivent par la file).
                var ancienne = _db.LireDestinationLogs(Id)!;
                actuelle.Active = false;
                _db.DestinationsLogs.Upsert(actuelle);
                foreach (var x in _db.LogsEnAttente.Query().Where(x => x.Reste.Contains(Id)).Select(x => x.Id).ToList()) _db.RetirerLogEnAttente(x, Id);
                EnvoyerAncienne(ancienne, _journal.Ecrire("Export des logs désactivé", Decrire(ancienne)));
                _db.ModifierEtatExport(Id, s => { s.EnEchecDepuis = null; s.DerniereErreur = ""; });
                TempData["Succes"] = "Export des logs désactivé.";
            }
            return RedirectToPage(null, null, null, Id);
        }

        if (Saisie(actuelle, out var d, out _, out var nouvelle) is { } erreur)
        {
            Charger(); Resultat = erreur; ResultatId = Id; ResultatSucces = false;
            return Page();
        }
        var etaitActive = actuelle is { Active: true };
        var changeDestination = etaitActive && (actuelle!.Hote != d.Hote || actuelle.Port != d.Port || actuelle.Transport != d.Transport);
        var modifie = !etaitActive || changeDestination || nouvelle || actuelle!.EnTeteNom != d.EnTeteNom || actuelle.Empreinte != d.Empreinte || actuelle.Facilite != d.Facilite;
        if (changeDestination)
        {
            // Changement d'adresse : l'ancienne destination recoit l'entree qui annonce le changement.
            var evt = _journal.Ecrire("Export des logs modifié", $"{Decrire(d)} (avant : adresse « {actuelle!.Hote} », port {actuelle.Port}, mode « {actuelle.Transport} »)");
            EnvoyerAncienne(actuelle, evt);
        }
        _db.DestinationsLogs.Upsert(d);
        _db.ModifierEtatExport(Id, s => { s.EnEchecDepuis = null; s.DerniereErreur = ""; });
        if (!etaitActive) _journal.Ecrire("Export des logs activé", Decrire(d));
        else if (!changeDestination && modifie) _journal.Ecrire("Export des logs modifié", Decrire(d));
        _export.Reveiller();
        TempData["Succes"] = etaitActive ? "Réglages de l'export enregistrés." : "Export des logs activé.";
        return RedirectToPage(null, null, null, Id);
    }

    public async Task<IActionResult> OnPostTesterAsync()
    {
        if (!Formats.Contains(Id)) return BadRequest();
        Charger();
        ResultatId = Id;
        if (Saisie(_db.LireDestinationLogs(Id), out var d, out var valeur, out _) is { } erreur) { Resultat = erreur; return Page(); }
        using var limite = CancellationTokenSource.CreateLinkedTokenSource(HttpContext.RequestAborted);
        limite.CancelAfter(TimeSpan.FromSeconds(30));
        string? echec;
        try { echec = await _export.TesterAsync(d, valeur, Auteur(), limite.Token); }
        catch (OperationCanceledException) { echec = "Le serveur n'a pas répondu à temps : vérifiez l'adresse, le port et le pare-feu."; }
        _journal.Ecrire("Test d'export des logs", echec is null ? $"{Decrire(d)} : message envoyé" : $"{Decrire(d)} : échec - {echec}");
        ResultatSucces = echec is null;
        Resultat = echec ?? "Message envoyé. Vérifiez dans Graylog qu'il apparaît (recherche : vigiead_event_code:log.export.test).";
        return Page();
    }

    private string Auteur() => User.FindFirst("preferred_username")?.Value ?? User.Identity?.Name ?? "(assistant local)";

    /// <summary>Envoi direct a l'ancienne destination, en arriere-plan : une destination muette ne bloque pas la page.</summary>
    private void EnvoyerAncienne(DestinationLogs ancienne, EvenementJournal evt)
    {
        var valeur = _secrets.Lire(ancienne.EnTeteValeurProtegee);
        _ = Task.Run(async () =>
        {
            using var limite = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try { await TransportLogs.EnvoyerAsync(ancienne, valeur, ExportLogs.Source, new[] { evt }, _ => { }, limite.Token); }
            catch (Exception e) { _log.LogWarning(Traducteur.Log("Export des logs : dernière entrée non remise à l'ancienne destination ({Erreur})"), Traducteur.LibreServeur(ExportLogs.Expliquer(e))); }
        });
    }
}
