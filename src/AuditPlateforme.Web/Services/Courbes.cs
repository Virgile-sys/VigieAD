using System.Globalization;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services;

/// <summary>Prepare les courbes d'anomalies (une par cible) a partir des mesures journalieres.</summary>
public static class Courbes
{
    public sealed record Serie(string Categorie, string Classe, IReadOnlyList<int?> Valeurs);
    public sealed record Graphique(string Cible, string Type, IReadOnlyList<DateTime> Dates, IReadOnlyList<Serie> Series)
    {
        public int Max => Math.Max(1, Series.SelectMany(s => s.Valeurs).Where(v => v.HasValue).Select(v => v!.Value).DefaultIfEmpty(0).Max());
    }

    /// <summary>Classe CSS par categorie : la couleur suit l'entite, jamais le rang.</summary>
    public static string Classe(string categorie) => categorie switch
    {
        Categories.Utilisateurs => "serie-1",
        Categories.Ordinateurs => "serie-2",
        _ => "serie-3",
    };

    public static readonly string[] Pas = { "jour", "semaine", "mois" };
    public static readonly int[] Periodes = { 30, 90, 365, 0 };

    /// <summary>Debut du regroupement : un comptage est un stock, on garde la derniere valeur de chaque periode.</summary>
    public static DateTime Groupe(DateTime jour, string pas) => pas switch
    {
        "semaine" => jour.AddDays(-(((int)jour.DayOfWeek + 6) % 7)),
        "mois" => new DateTime(jour.Year, jour.Month, 1),
        _ => jour,
    };

    public static Graphique Une(IReadOnlyList<Mesure> liste, string cible, string type, string[] categories, string pas)
    {
        var propres = liste.Where(m => m.Cible.Equals(cible, StringComparison.OrdinalIgnoreCase) && categories.Contains(m.Categorie)).ToList();
        var parGroupe = propres.GroupBy(m => (Groupe(m.Jour, pas), m.Categorie))
            .ToDictionary(g => g.Key, g => g.OrderBy(m => m.Jour).Last().Anomalies);
        var dates = parGroupe.Keys.Select(k => k.Item1).Distinct().OrderBy(d => d).ToList();
        var series = categories.Where(c => propres.Any(m => m.Categorie == c))
            .Select(c => new Serie(c, Classe(c), dates.Select(d => parGroupe.TryGetValue((d, c), out var v) ? v : (int?)null).ToList()))
            .ToList();
        return new Graphique(cible, type, dates, series);
    }

    public static List<Graphique> Construire(IEnumerable<Mesure> mesures, IEnumerable<DomaineAD> domaines, IEnumerable<ServeurFichiers> serveurs, string pas)
    {
        var liste = mesures.ToList();
        var resultat = new List<Graphique>();
        foreach (var d in domaines.OrderBy(d => d.Nom))
            resultat.Add(Une(liste, d.Nom, "Domaine", new[] { Categories.Utilisateurs, Categories.Ordinateurs }, pas));
        foreach (var s in serveurs.OrderBy(s => s.Nom))
            resultat.Add(Une(liste, s.Nom, "Serveur", new[] { Categories.Permissions }, pas));
        return resultat;
    }

    /// <summary>
    /// Courbe globale : somme des domaines, categorie par categorie. A une date ou un domaine n'a pas de mesure,
    /// sa derniere valeur connue est reprise (un comptage est un stock) ; avant sa premiere mesure, il ne compte pas.
    /// </summary>
    public static Graphique? Somme(string titre, IReadOnlyList<Graphique> graphiques)
    {
        var avecDonnees = graphiques.Where(g => g.Dates.Count > 0).ToList();
        if (avecDonnees.Count == 0) return null;
        var dates = avecDonnees.SelectMany(g => g.Dates).Distinct().OrderBy(d => d).ToList();
        var categories = avecDonnees.SelectMany(g => g.Series.Select(s => s.Categorie)).Distinct()
            .OrderBy(c => Classe(c)).ToList();
        var series = new List<Serie>();
        foreach (var c in categories)
        {
            var valeurs = new int?[dates.Count];
            foreach (var g in avecDonnees)
            {
                var s = g.Series.FirstOrDefault(x => x.Categorie == c);
                if (s is null) continue;
                var parDate = new Dictionary<DateTime, int>();
                for (var i = 0; i < g.Dates.Count; i++) if (s.Valeurs[i] is { } v) parDate[g.Dates[i]] = v;
                int? dernier = null;
                for (var i = 0; i < dates.Count; i++)
                {
                    if (parDate.TryGetValue(dates[i], out var v)) dernier = v;
                    if (dernier is { } d) valeurs[i] = (valeurs[i] ?? 0) + d;
                }
            }
            series.Add(new Serie(c, Classe(c), valeurs));
        }
        return new Graphique(titre, "Global", dates, series);
    }

    /// <summary>
    /// Couleur d'un serveur de fichiers : rang du serveur parmi tous les serveurs actifs (la couleur suit le serveur,
    /// pas la selection). Huit teintes dans l'ordre valide ; au-dela, memes teintes en pointille (double encodage).
    /// </summary>
    public static string ClasseServeur(int rang)
    {
        var r = Math.Max(0, rang);
        return $"srv srv-{r % 8 + 1}" + (r >= 8 ? " pointille" : "");
    }

    /// <summary>
    /// Un seul graphique pour plusieurs serveurs de fichiers : une serie par serveur (Categorie = nom du serveur).
    /// Pas de report de valeur : un serveur sans mesure a une date n'a pas de point.
    /// </summary>
    public static Graphique Fusion(string titre, IReadOnlyList<Graphique> graphiques, Func<string, string> classe)
    {
        var avecDonnees = graphiques.Where(g => g.Dates.Count > 0 && g.Series.Count > 0).ToList();
        var dates = avecDonnees.SelectMany(g => g.Dates).Distinct().OrderBy(d => d).ToList();
        var series = avecDonnees.Select(g =>
        {
            var s = g.Series[0];
            var parDate = new Dictionary<DateTime, int?>();
            for (var i = 0; i < g.Dates.Count; i++) parDate[g.Dates[i]] = s.Valeurs[i];
            return new Serie(g.Cible, classe(g.Cible), dates.Select(d => parDate.TryGetValue(d, out var v) ? v : null).ToList());
        }).ToList();
        return new Graphique(titre, "Serveurs", dates, series);
    }

    /// <summary>Echelle "ronde" pour l'axe vertical : 4 graduations entieres et rondes.</summary>
    public static int Plafond(int max)
    {
        var brut = Math.Max(1, max) / 4.0;
        var p = Math.Pow(10, Math.Floor(Math.Log10(brut)));
        foreach (var f in new[] { 1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10 })
        {
            var pas = f * p;
            if (pas >= brut && pas >= 1 && Math.Abs(pas - Math.Round(pas)) < 1e-9) return (int)Math.Round(pas) * 4;
        }
        return (int)Math.Ceiling(brut) * 4;
    }

    public static string Libelle(DateTime d, string pas, CultureInfo c) => pas switch
    {
        "mois" => d.ToString("MMM yyyy", c),
        "semaine" => d.ToString("dd/MM", c),
        _ => d.ToString("dd/MM", c),
    };

    public static string F(double v) => v.ToString("0.#", CultureInfo.InvariantCulture);
}
