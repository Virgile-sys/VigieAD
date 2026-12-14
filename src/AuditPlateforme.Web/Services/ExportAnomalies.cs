using System.Text;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>Export CSV (Excel) des anomalies affichees : telechargement depuis la page Anomalies seulement, jamais joint aux mails.</summary>
public static class ExportAnomalies
{
    public static string NomFichier(IReadOnlyCollection<string> cibles)
        => "anomalies-" + new string((cibles.Count == 1 ? cibles.First() : "cibles").Where(c => char.IsLetterOrDigit(c) || c is '.' or '-').ToArray())
           + "-" + DateTime.Now.ToString("yyyyMMdd") + ".csv";

    /// <summary>CSV UTF-8 avec BOM (Excel), separateur « ; », protege contre l'injection de formules.</summary>
    public static byte[] Csv(IEnumerable<Anomalie> anomalies, Func<Anomalie, (bool Connue, DateTime? Date)> connexion, Func<Anomalie, string?> type, Traducteur t)
    {
        static string Champ(string? v)
        {
            v ??= "";
            if (v.Length > 0 && "=+-@\t\r".Contains(v[0])) v = "'" + v;
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(';', new[] { "Cible", "Catégorie", "Type", "Criticité", "Score", "Objet", "Dernière connexion", "Raisons" }.Select(x => Champ(t[x]))));
        foreach (var a in anomalies)
        {
            var (connue, date) = connexion(a);
            sb.AppendLine(string.Join(';', new[] { a.Cible, t[a.Categorie], type(a) is { } ty ? t[ty] : "", t[a.Criticite], a.Score.ToString(), a.Objet,
                !connue ? "" : date?.ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? t["Jamais"], t.Libre(a.Raisons) }.Select(Champ)));
        }
        return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
    }
}
