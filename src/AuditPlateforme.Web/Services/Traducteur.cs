using System.Collections.Concurrent;
using System.Globalization;
using System.Text.RegularExpressions;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Traduction de l'interface. Le texte francais sert de cle ; la langue vient du choix de l'utilisateur
/// (cookie), a defaut de la langue par defaut de la plateforme (Parametres, anglais a l'installation).
/// Un texte sans traduction s'affiche en francais.
/// </summary>
public sealed class Traducteur
{
    public static readonly string[] Langues = { "en", "fr" };
    public const string Cookie = "__Host-AuditPlateforme-Langue";
    private static readonly ConcurrentDictionary<string, byte> Manquants = new();
    private readonly ILogger<Traducteur> _log;
    public Traducteur(ILogger<Traducteur> log) => _log = log;

    private static volatile string _langueServeur = "en";

    /// <summary>
    /// Langue par defaut de la plateforme : utilisateurs sans choix, mails, descriptions creees dans Entra ID
    /// et journaux techniques (logs) du serveur.
    /// </summary>
    public static string LangueServeur
    {
        get => _langueServeur;
        set => _langueServeur = Langues.Contains(value) ? value : "en";
    }

    public static CultureInfo CultureServeur => CultureInfo.GetCultureInfo(LangueServeur);

    public static bool Anglais => CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "en";
    private static bool ServeurAnglais => LangueServeur == "en";

    public string this[string fr]
    {
        get
        {
            if (!Anglais) return fr switch { Data.Criticites.Eleve => "ÉLEVÉ", Data.Criticites.ANettoyer => "À NETTOYER", _ => fr };
            if (Textes.Anglais.TryGetValue(fr, out var en)) return en;
            if (Manquants.TryAdd(fr, 0)) _log.LogDebug("Missing translation: {Texte}", fr);
            return fr;
        }
    }

    /// <summary>Auteur d'une entree du journal : les auteurs internes sont traduits, les vrais comptes affiches tels quels.</summary>
    public string Auteur(string? auteur) => auteur switch
    {
        null or "" => "",
        "Système" => this["(système)"],
        "(moteur d'audit)" or "(assistant local)" or "Admin (compte de secours)" or "Serveur (localhost)" => this[auteur],
        _ => auteur,
    };

    /// <summary>Texte avec parametres : T.F("Domaine « {0} » enregistré.", nom).</summary>
    public string F(string fr, params object?[] args) => string.Format(CultureInfo.CurrentCulture, this[fr], args);

    /// <summary>Texte dans la langue de la plateforme (mails, Entra ID), quelle que soit la langue de la requete.</summary>
    public static string Serveur(string fr) => ServeurAnglais && Textes.Anglais.TryGetValue(fr, out var en) ? en : fr;

    /// <summary>Modele de message de log dans la langue de la plateforme (les noms entre accolades sont conserves).</summary>
    public static string Log(string fr) => Serveur(fr);

    /// <summary>Texte libre (messages enregistres en francais) traduit dans la langue de la plateforme.</summary>
    public static string LibreServeur(string texte) => ServeurAnglais ? Traduire(texte, 0) : texte;

    /// <summary>
    /// Bascule le fil courant dans la langue de la plateforme (mails et rapports construits hors requete),
    /// puis restaure la langue precedente.
    /// </summary>
    public static IDisposable EnLangueServeur()
    {
        var (c, ui) = (CultureInfo.CurrentCulture, CultureInfo.CurrentUICulture);
        CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureServeur;
        return new Restauration(() => { CultureInfo.CurrentCulture = c; CultureInfo.CurrentUICulture = ui; });
    }

    private sealed class Restauration : IDisposable
    {
        private Action? _a;
        public Restauration(Action a) => _a = a;
        public void Dispose() { _a?.Invoke(); _a = null; }
    }

    /// <summary>
    /// Traduit un texte produit par le code (bandeaux, erreurs, raisons d'anomalie, journal, etapes d'audit) :
    /// chaque morceau separe par " ; " ou " / " est cherche tel quel, puis avec ses nombres et valeurs entre
    /// guillemets remplaces par {0}, {1}..., puis contre les modeles du dictionnaire ({0} = n'importe quel texte,
    /// lui-meme traduit si possible).
    /// </summary>
    public string Libre(string texte)
    {
        if (!Anglais || string.IsNullOrEmpty(texte)) return texte;
        return Traduire(texte, 0);
    }

    private const int ProfondeurMax = 4;

    private static string Traduire(string texte, int profondeur)
    {
        if (string.IsNullOrEmpty(texte)) return texte;
        if (Textes.Anglais.TryGetValue(texte, out var entier)) return entier;
        if (Modele(texte, profondeur) is { } m) return m;
        return string.Join(" ; ", texte.Split(" ; ").Select(bloc => string.Join(" / ", bloc.Split(" / ").Select(b => Phrases(b, profondeur)))));
    }

    // Variables : nombres et valeurs entre guillemets francais (noms de comptes, systemes...).
    private static readonly Regex Variables = new(@"(?<=« )[^»]*(?= »)|\d+", RegexOptions.None, TimeSpan.FromSeconds(1));
    private static readonly Regex FinDePhrase = new(@"(?<=[.!?])\s+(?=[A-ZÀ-Ý«])", RegexOptions.None, TimeSpan.FromSeconds(1));

    private static string Phrases(string bloc, int profondeur)
    {
        var direct = Morceau(bloc, profondeur);
        if (!ReferenceEquals(direct, bloc)) return direct;
        var morceaux = FinDePhrase.Split(bloc);
        return morceaux.Length == 1 ? bloc : string.Join(" ", morceaux.Select(m => Morceau(m, profondeur)));
    }

    private static string Morceau(string m, int profondeur)
    {
        if (Textes.Anglais.TryGetValue(m, out var direct)) return direct;
        var valeurs = new List<string>();
        var cle = Variables.Replace(m, x => { valeurs.Add(x.Value); return "{" + (valeurs.Count - 1) + "}"; });
        if (Textes.Anglais.TryGetValue(cle, out var modele))
        {
            try { return string.Format(CultureInfo.InvariantCulture, modele, valeurs.ToArray<object>()); }
            catch (FormatException) { }
        }
        if (Modele(m, profondeur) is { } t) return t;
        // Plusieurs phrases : traduites une par une (Phrases), pas comme un « libelle : detail ».
        if (FinDePhrase.IsMatch(m)) return m;
        // "Libellé connu : détail" (détail = message d'erreur systeme) : on traduit le libelle, le detail si possible.
        var i = m.IndexOf(" : ", StringComparison.Ordinal);
        if (i > 0)
        {
            var tete = Morceau(m[..i] + " :", profondeur);
            if (!tete.EndsWith(" :", StringComparison.Ordinal)) return tete + " " + Phrases(m[(i + 3)..], profondeur);
            // Libelle connu sans les deux-points (ex. une frequence d'envoi) : "Daily: detail".
            var nom = m[..i];
            var nomTraduit = Morceau(nom, profondeur);
            if (!ReferenceEquals(nomTraduit, nom) && nomTraduit != nom) return nomTraduit + ": " + Phrases(m[(i + 3)..], profondeur);
        }
        return m;
    }

    // ---------- Modeles : cles du dictionnaire contenant {0}, {1}... ; chaque parametre accepte n'importe quel texte.
    private sealed record ModeleTexte(Regex Motif, string Indice, string Anglais, string? DernierParametreFinDePhrase);
    private static readonly Lazy<ModeleTexte[]> Modeles = new(ConstruireModeles);
    private static readonly Regex Parametre = new(@"\{(\d+)\}", RegexOptions.None, TimeSpan.FromSeconds(1));

    private static ModeleTexte[] ConstruireModeles()
    {
        var liste = new List<ModeleTexte>();
        foreach (var (fr, en) in Textes.Anglais)
        {
            if (!fr.Contains('{')) continue;
            var morceaux = Parametre.Split(fr); // texte, n, texte, n, texte...
            if (morceaux.Length < 3) continue;
            var sb = new System.Text.StringBuilder("^");
            var vus = new HashSet<string>();
            var valide = true;
            for (var i = 0; i < morceaux.Length; i++)
            {
                if (i % 2 == 0) { sb.Append(Regex.Escape(morceaux[i])); continue; }
                var n = morceaux[i];
                if (!vus.Add(n)) { valide = false; break; }
                sb.Append("(?<p").Append(n).Append(">.+?)");
            }
            if (!valide) continue;
            // Indice : le plus long morceau fixe, pour ecarter vite les modeles qui ne peuvent pas convenir.
            var indice = morceaux.Where((_, i) => i % 2 == 0).OrderByDescending(s => s.Length).First();
            if (indice.Trim().Length < 3) continue;
            // Modele termine par "{n}." : {n} ne doit pas avaler les phrases suivantes d'un message compose.
            var finPhrase = morceaux.Length >= 3 && morceaux[^1] is "." or "!" or "?" ? morceaux[^2] : null;
            liste.Add(new ModeleTexte(new Regex(sb.Append('$').ToString(), RegexOptions.Singleline, TimeSpan.FromMilliseconds(200)), indice, en, finPhrase));
        }
        // Les modeles les plus precis d'abord.
        return liste.OrderByDescending(m => m.Indice.Length).ToArray();
    }

    private static string? Modele(string texte, int profondeur)
    {
        if (profondeur >= ProfondeurMax || texte.Length > 4000) return null;
        foreach (var m in Modeles.Value)
        {
            if (!texte.Contains(m.Indice, StringComparison.Ordinal)) continue;
            Match r;
            try { r = m.Motif.Match(texte); } catch (RegexMatchTimeoutException) { continue; }
            if (!r.Success) continue;
            if (m.DernierParametreFinDePhrase is { } n && FinDePhrase.IsMatch(r.Groups["p" + n].Value)) continue;
            try
            {
                return Parametre.Replace(m.Anglais, x =>
                {
                    var g = r.Groups["p" + x.Groups[1].Value];
                    return g.Success ? Traduire(g.Value, profondeur + 1) : x.Value;
                });
            }
            catch (RegexMatchTimeoutException) { return null; }
        }
        return null;
    }
}
