using AuditPlateforme.Web.Data;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuditPlateforme.Web.Pages;

public class JournalModel : PageModel
{
    private readonly BaseDonnees _db;
    public JournalModel(BaseDonnees db) => _db = db;
    public List<EvenementJournal> Evenements { get; private set; } = new();

    public void OnGet()
        => Evenements = _db.Evenements.Query().OrderByDescending(e => e.Date).Limit(500).ToList();
}
