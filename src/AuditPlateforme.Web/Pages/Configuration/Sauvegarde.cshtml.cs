using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages.Configuration;

public class SauvegardeModel : PageModel
{
    private const long TailleMax = 2 * 1024 * 1024;
    private readonly Sauvegarde _sauvegarde;
    private readonly Journal _journal;
    private readonly ActivationEntra _activation;
    private readonly ILogger<SauvegardeModel> _log;
    private readonly BaseDonnees _db;
    private readonly CheminsApplication _chemins;
    private readonly Traducteur _t;

    public SauvegardeModel(Sauvegarde sauvegarde, Journal journal, ActivationEntra activation, ILogger<SauvegardeModel> log, BaseDonnees db, CheminsApplication chemins, Traducteur t)
    { _sauvegarde = sauvegarde; _journal = journal; _activation = activation; _log = log; _db = db; _chemins = chemins; _t = t; }

    // ---------------------------------------------------------------- Stockage et conservation
    public const int MinJournalJours = 30, MinJournalEntrees = 1000, MinMesuresJours = 100;

    /// <summary>Ligne du tableau de stockage. Classe : couleur dans le camembert (null = regroupe dans « Autres »).</summary>
    public sealed record Ligne(string Libelle, int N, long Octets, string? Classe, string Aide);
    public List<Ligne> Stockage { get; private set; } = new();
    public long OctetsFichier { get; private set; }
    public Parametres Reglages { get; private set; } = new();
    public DateTime? JournalPlusAncien { get; private set; }
    public DateTime? MesurePlusAncienne { get; private set; }
    public List<ArchiveAudit> ListeArchives { get; private set; } = new();
    public BaseDonnees Db => _db;

    public void OnGet() => Charger();

    private void Charger()
    {
        var cache = TimeSpan.FromMinutes(10);
        Ligne L(string libelle, string? classe, string aide, params string[] noms) { var (n, o) = _db.TailleCollections(cache, noms); return new Ligne(libelle, n, o, classe, aide); }
        var (na, oa) = ArchivesAudit.Taille(_db);
        Stockage = new()
        {
            L("Utilisateurs", "part-1", "dernier audit", "utilisateurs"),
            L("Parc informatique", "part-2", "dernier audit", "postes"),
            L("Entra ID", "part-3", "dernier audit", "comptesentra"),
            L("Serveurs de fichiers", "part-4", "dernier scan", "dossiers", "scansntfs", "comptesntfs"),
            L("Journal", "part-5", "actions et file d'export", "journal", "logsenattente"),
            new Ligne("Archives des audits", na, oa, "part-6", "compressées"),
            L("Historique des courbes", null, "mesures quotidiennes", "mesures"),
            L("Anomalies", null, "dernier audit", "anomalies"),
        };
        OctetsFichier = _db.TailleFichier(_chemins.Donnees);
        var reste = Math.Max(0, OctetsFichier - Stockage.Sum(x => x.Octets));
        Stockage.Add(new Ligne("Autres", 0, reste, null, "configuration, index, espace libre du fichier"));
        Reglages = _db.LireParametres();
        JournalPlusAncien = _db.Evenements.Query().OrderBy(e => e.Date).Limit(1).FirstOrDefault()?.Date;
        MesurePlusAncienne = _db.Mesures.Query().OrderBy(m => m.Jour).Limit(1).FirstOrDefault()?.Jour;
        ListeArchives = _db.Archives.Query().OrderByDescending(x => x.Le).Limit(300).ToList();
    }

    public static string Taille(Traducteur t, long o) => o >= 1L << 30 ? t.F("{0} Go", (o / 1073741824.0).ToString("0.0")) : o >= 1 << 20 ? t.F("{0} Mo", (o / 1048576.0).ToString("0.0")) : t.F("{0} Ko", (o / 1024.0).ToString("0"));

    public int JournalASupprimer(int jours, int max)
    {
        var total = _db.Evenements.Count();
        // Limite calculee avant la requete : LiteDB evalue mal un appel de methode dans l'expression.
        var limite = DateTime.UtcNow.AddDays(-Math.Max(0, jours));
        var parDate = jours > 0 ? _db.Evenements.Count(e => e.Date < limite) : 0;
        var restant = total - parDate;
        return parDate + (max > 0 && restant > max ? restant - max : 0);
    }
    public int MesuresASupprimer(int jours) { if (jours <= 0) return 0; var l = DateTime.Today.AddDays(-jours); return _db.Mesures.Count(m => m.Jour < l); }

    public IActionResult OnPostConservationJournal(int jours, int entrees)
    {
        if (jours < 0 || entrees < 0 || (jours > 0 && jours < MinJournalJours) || (entrees > 0 && entrees < MinJournalEntrees) || jours > 36500 || entrees > 10_000_000)
        {
            TempData["Erreur"] = _t.F("Conservation refusée : au moins {0} jours et {1} entrées (0 = illimité). Le journal sert de trace en cas d'incident.", MinJournalJours, MinJournalEntrees);
            return RedirectToPage(null, null, "conservation");
        }
        var p = _db.LireParametres();
        var (joursAvant, entreesAvant) = (p.JournalJours, p.JournalMaxEntrees);
        p.JournalJours = jours; p.JournalMaxEntrees = entrees;
        _db.EnregistrerParametres(p);
        // Trace AVANT la suppression : le changement de conservation reste visible meme s'il efface des entrees.
        _journal.Ecrire("Conservation du journal modifiée", $"Jours : {joursAvant} -> {jours} ; entrées au plus : {entreesAvant} -> {entrees} (0 = illimité)");
        var n = _db.PurgerJournal(jours, entrees);
        if (n > 0) _journal.Ecrire("Conservation du journal appliquée", $"{n} entrée(s) supprimée(s)");
        _db.ViderCacheTailles();
        TempData["Succes"] = n > 0 ? _t.F("Conservation enregistrée : {0} entrée(s) ancienne(s) supprimée(s).", n) : _t["Conservation enregistrée."];
        return RedirectToPage(null, null, "conservation");
    }

    public IActionResult OnPostConservationHistorique(int jours)
    {
        if (jours < 0 || (jours > 0 && jours < MinMesuresJours) || jours > 36500)
        {
            TempData["Erreur"] = _t.F("Conservation refusée : au moins {0} jours (0 = illimité), pour garder les courbes sur 90 jours et les comparaisons mensuelles.", MinMesuresJours);
            return RedirectToPage(null, null, "conservation");
        }
        var p = _db.LireParametres();
        var avant = p.MesuresJours;
        p.MesuresJours = jours;
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Conservation de l'historique modifiée", $"Jours : {avant} -> {jours} (0 = illimité)");
        var n = _db.PurgerMesures(jours);
        if (n > 0) _journal.Ecrire("Conservation de l'historique appliquée", $"{n} mesure(s) quotidienne(s) supprimée(s)");
        TempData["Succes"] = n > 0 ? _t.F("Conservation enregistrée : {0} mesure(s) quotidienne(s) supprimée(s).", n) : _t["Conservation enregistrée."];
        return RedirectToPage(null, null, "conservation");
    }

    public IActionResult OnPostConservationArchives(Dictionary<string, int> jours, Dictionary<string, int> mo)
    {
        var p = _db.LireParametres();
        p.Archives ??= new();
        var avant = new List<string>(); var apres = new List<string>();
        foreach (var c in CategoriesArchive.Toutes)
        {
            var j = jours.GetValueOrDefault(c); var m = mo.GetValueOrDefault(c);
            if (j is < 0 or > ArchivesAudit.MaxJours || m is < 0 or > ArchivesAudit.MaxMo)
            {
                TempData["Erreur"] = _t.F("Conservation refusée : de 0 à {0} jours et de 0 à {1} Mo par catégorie.", ArchivesAudit.MaxJours, ArchivesAudit.MaxMo);
                return RedirectToPage(null, null, "archives");
            }
            var r = ArchivesAudit.Reglage(p, c);
            avant.Add($"{c}={r.Jours}/{r.MaxMo}");
            apres.Add($"{c}={j}/{m}");
            p.Archives[c] = new ReglageArchive { Jours = j, MaxMo = m };
        }
        _db.EnregistrerParametres(p);
        _journal.Ecrire("Conservation des archives modifiée", $"{string.Join(", ", avant)} -> {string.Join(", ", apres)} (jours/Mo ; 0 jour = pas d'archive, 0 Mo = sans limite)");
        var n = ArchivesAudit.Purger(_db);
        if (n > 0) _journal.Ecrire("Conservation des archives appliquée", $"{n} archive(s) d'audit supprimée(s)");
        TempData["Succes"] = n > 0 ? _t.F("Conservation enregistrée : {0} archive(s) supprimée(s).", n) : _t["Conservation enregistrée."];
        return RedirectToPage(null, null, "archives");
    }

    /// <summary>Consultation d'un ancien audit : export CSV de l'archive (meme format que la page d'origine), journalise.</summary>
    public IActionResult OnGetArchive(string id)
    {
        if (Ids.Lire(id) is not { } oid || _db.Archives.FindById(oid) is not { } a) return NotFound();
        byte[] csv = a.Categorie switch
        {
            CategoriesArchive.Utilisateurs => ExportUtilisateurs.Csv(ArchivesAudit.Lire<CompteUtilisateur>(_db, a), _t, false),
            CategoriesArchive.Parc => ExportParc.Csv(ArchivesAudit.Lire<Poste>(_db, a), _t),
            CategoriesArchive.Entra => ExportEntra.Csv(ArchivesAudit.Lire<CompteEntra>(_db, a), _t),
            _ => ExportNtfs.Csv(ArchivesAudit.Lire<DossierNtfs>(_db, a), _t),
        };
        _journal.Ecrire("Archive d'audit téléchargée", $"{CategoriesArchive.Libelle(a.Categorie)} « {a.Cible} » du {a.Le.ToLocalTime():dd/MM/yyyy HH:mm} : {a.Nombre} élément(s)");
        var nomCible = new string(a.Cible.Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '.' ? ch : '_').ToArray());
        return File(csv, "text/csv; charset=utf-8", $"vigiead-archive-{a.Categorie}-{nomCible}-{a.Le.ToLocalTime():yyyyMMdd-HHmm}.csv");
    }

    public IActionResult OnPostSupprimerArchive(string id)
    {
        if (Ids.Lire(id) is not { } oid || _db.Archives.FindById(oid) is not { } a) return RedirectToPage(null, null, "archives");
        ArchivesAudit.Supprimer(_db, a);
        _db.ViderCacheTailles();
        _journal.Ecrire("Archive d'audit supprimée", $"{CategoriesArchive.Libelle(a.Categorie)} « {a.Cible} » du {a.Le.ToLocalTime():dd/MM/yyyy HH:mm}");
        TempData["Succes"] = _t["Archive supprimée."];
        return RedirectToPage(null, null, "archives");
    }

    [BindProperty] public string? Phrase { get; set; }
    [BindProperty] public string? PhraseConfirmation { get; set; }
    [BindProperty] public bool InclureMicrosoft { get; set; } = true;
    [BindProperty] public IFormFile? Fichier { get; set; }
    [BindProperty] public bool ConfirmerRemplacement { get; set; }

    public IActionResult OnPostExporter()
    {
        if (string.IsNullOrEmpty(Phrase) || Phrase.Length < Sauvegarde.LongueurMinPhrase)
            ModelState.AddModelError(nameof(Phrase), $"{Sauvegarde.LongueurMinPhrase} caractères minimum.");
        else if (Phrase != PhraseConfirmation)
            ModelState.AddModelError(nameof(PhraseConfirmation), "Les deux saisies ne correspondent pas.");
        if (!ModelState.IsValid) { Charger(); return Page(); }

        var contenu = _sauvegarde.Exporter(Phrase!, InclureMicrosoft);
        _journal.Ecrire("Configuration exportée", InclureMicrosoft ? "avec la connexion Microsoft" : "sans la connexion Microsoft");
        return File(contenu, "application/octet-stream", $"audit-configuration-{DateTime.Now:yyyyMMdd-HHmm}.auditcfg");
    }

    public async Task<IActionResult> OnPostImporterAsync()
    {
        if (Fichier is null || Fichier.Length == 0) ModelState.AddModelError(nameof(Fichier), "Choisissez un fichier.");
        else if (Fichier.Length > TailleMax) ModelState.AddModelError(nameof(Fichier), "Fichier trop volumineux.");
        if (string.IsNullOrEmpty(Phrase)) ModelState.AddModelError("PhraseImport", "Saisissez la phrase secrète.");
        if (!ConfirmerRemplacement) ModelState.AddModelError(nameof(ConfirmerRemplacement), "Cochez la case pour confirmer le remplacement.");
        if (!ModelState.IsValid) { Charger(); return Page(); }

        using var ms = new MemoryStream();
        await Fichier!.CopyToAsync(ms);
        try
        {
            var redemarrer = _sauvegarde.Importer(ms.ToArray(), Phrase!);
            _journal.Ecrire("Configuration importée", Fichier.FileName);
            if (redemarrer)
            {
                _activation.Appliquer();
                TempData["Succes"] = "Configuration importée. La connexion Microsoft a été mise à jour et appliquée.";
            }
            else TempData["Succes"] = "Configuration importée.";
        }
        catch (InvalidDataException e)
        {
            _journal.Ecrire("Import de configuration refusé", e.Message);
            TempData["Erreur"] = e.Message;
        }
        catch (Exception e)
        {
            _log.LogError(e, Traducteur.Log("Echec de l'import de configuration"));
            TempData["Erreur"] = "L'import a échoué ; aucune modification n'a été appliquée.";
        }
        return RedirectToPage();
    }
}
