using System.Globalization;
using System.Text;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

public class JournalModel : PageModel
{
    private readonly BaseDonnees _db;
    private readonly Journal _journal;
    private readonly Traducteur _t;
    public JournalModel(BaseDonnees db, Journal journal, Traducteur t) { _db = db; _journal = journal; _t = t; }

    public static readonly int[] TaillesPage = { 50, 100, 250, 500, 1000 };

    [BindProperty(SupportsGet = true, Name = "q")] public string? Recherche { get; set; }
    [BindProperty(SupportsGet = true, Name = "du")] public DateTime? Du { get; set; }
    [BindProperty(SupportsGet = true, Name = "au")] public DateTime? Au { get; set; }
    [BindProperty(SupportsGet = true, Name = "n")] public int ParPage { get; set; } = 100;
    [BindProperty(SupportsGet = true, Name = "p")] public int NumPage { get; set; } = 1;

    public List<EvenementJournal> Evenements { get; private set; } = new();
    public int Total { get; private set; }
    public int Pages { get; private set; } = 1;

    private List<EvenementJournal> Filtrer()
    {
        if (Recherche?.Length > 200) Recherche = Recherche[..200];
        var q = _db.Evenements.Query();
        if (Du is { } du) { var d = du.Date.ToUniversalTime(); q = q.Where(e => e.Date >= d); }
        if (Au is { } au) { var a = au.Date.AddDays(1).ToUniversalTime(); q = q.Where(e => e.Date < a); }
        var l = q.OrderByDescending(e => e.Date).ToList();
        if (!string.IsNullOrWhiteSpace(Recherche))
        {
            // Recherche sur le texte enregistre ET sur le texte affiche (traduit), date comprise au format affiche.
            var termes = Recherche.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            l = l.Where(e =>
            {
                var texte = string.Join(' ', e.Date.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss"), e.Date.ToLocalTime().ToString("yyyy-MM-dd"),
                    e.Utilisateur, _t.Auteur(e.Utilisateur), e.AdresseIp, e.Action, e.Detail, _t[e.Action], _t.Libre(e.Detail));
                return termes.All(m => texte.Contains(m, StringComparison.CurrentCultureIgnoreCase));
            }).ToList();
        }
        return l;
    }

    public void OnGet()
    {
        if (!TaillesPage.Contains(ParPage)) ParPage = 100;
        var l = Filtrer();
        Total = l.Count;
        Pages = Math.Max(1, (Total + ParPage - 1) / ParPage);
        NumPage = Math.Clamp(NumPage, 1, Pages);
        Evenements = l.Skip((NumPage - 1) * ParPage).Take(ParPage).ToList();
    }

    /// <summary>Export CSV des entrees filtrees (UTF-8 BOM, « ; », formules neutralisees : les textes peuvent venir de l'exterieur).</summary>
    public IActionResult OnGetCsv()
    {
        var l = Filtrer();
        static string Champ(string? v)
        {
            v ??= "";
            if (v.Length > 0 && "=+-@\t\r".Contains(v[0])) v = "'" + v;
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(';', new[] { "Date", "Utilisateur", "Adresse IP", "Action", "Détail" }.Select(x => Champ(_t[x]))));
        foreach (var e in l)
            sb.AppendLine(string.Join(';', new[] { e.Date.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), _t.Auteur(e.Utilisateur), e.AdresseIp, _t[e.Action], _t.Libre(e.Detail) }.Select(Champ)));
        _journal.Ecrire("Journal exporté (CSV)", $"{l.Count} entrée(s)" + (string.IsNullOrWhiteSpace(Recherche) && Du is null && Au is null ? "" : " (filtrées)"));
        var octets = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
        return File(octets, "text/csv; charset=utf-8", "journal-vigiead-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".csv");
    }

    public string Lien(int? page = null, int? n = null)
    {
        var d = new Dictionary<string, string?>();
        if (!string.IsNullOrWhiteSpace(Recherche)) d["q"] = Recherche;
        if (Du is { } du) d["du"] = du.ToString("yyyy-MM-dd");
        if (Au is { } au) d["au"] = au.ToString("yyyy-MM-dd");
        if ((n ?? ParPage) != 100) d["n"] = (n ?? ParPage).ToString();
        if ((page ?? 1) > 1) d["p"] = page.ToString();
        return Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("/Journal", d);
    }

}
