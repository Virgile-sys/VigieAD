using System.Text;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>Envoie a chaque destinataire le rapport correspondant a sa frequence, apres un audit planifie.</summary>
public sealed class Rapports
{
    private readonly BaseDonnees _db;
    private readonly EnvoiMail _envoi;
    private readonly Journal _journal;

    private readonly Traducteur _t;
    public Rapports(BaseDonnees db, EnvoiMail envoi, Journal journal, Traducteur t) { _db = db; _envoi = envoi; _journal = journal; _t = t; }

    /// <summary>Pages HTML jointes (parc et/ou utilisateurs, CSV inclus), en francais ; celles qui depassent la taille autorisee sont signalees.</summary>
    private List<EnvoiMail.PieceJointe> Pieces(Parametres p, Messagerie m, List<string> notes)
    {
        var pieces = new List<EnvoiMail.PieceJointe>();
        if (!m.JoindreParc && !m.JoindreUtilisateurs) return pieces;
        var (c, ui) = (System.Globalization.CultureInfo.CurrentCulture, System.Globalization.CultureInfo.CurrentUICulture);
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.CurrentUICulture = new System.Globalization.CultureInfo("fr-FR");
            var depuis = DateTime.Today.AddDays(-90);
            var mesures = _db.Mesures.Find(x => x.Jour >= depuis).ToList();
            void Ajouter(string nom, byte[] octets, string libelle)
            {
                if (pieces.Sum(x => x.Contenu.Length) + octets.Length > EnvoiMail.TailleMaxPieces)
                    notes.Add($"{libelle} non joint (trop volumineux pour un mail) : exportez-le depuis la plateforme.");
                else pieces.Add(new EnvoiMail.PieceJointe(nom, "text/html", octets));
            }
            if (m.JoindreParc && ExportParc.PourRapport(_db) is { Count: > 0 } postes)
            {
                var domaines = postes.Select(x => x.Cible).Distinct().OrderBy(x => x).ToList();
                Ajouter(ExportParc.NomFichier("html", domaines),
                    System.Text.Encoding.UTF8.GetBytes(ExportParc.Html(postes, _t, p.NomOrganisation, "ordinateurs activés", domaines, mesures)), "Parc informatique");
            }
            if (m.JoindreUtilisateurs && ExportUtilisateurs.PourRapport(_db) is { Count: > 0 } comptes)
            {
                var domaines = comptes.Select(x => x.Cible).Distinct().OrderBy(x => x).ToList();
                Ajouter(ExportUtilisateurs.NomFichier("html", domaines),
                    System.Text.Encoding.UTF8.GetBytes(ExportUtilisateurs.Html(comptes, _t, new ClassementComptes(p).Configure, p.NomOrganisation, "comptes activés", domaines, mesures)), "Liste des utilisateurs");
            }
        }
        finally { System.Globalization.CultureInfo.CurrentCulture = c; System.Globalization.CultureInfo.CurrentUICulture = ui; }
        return pieces;
    }

    public sealed record Ligne(string Cible, string Categorie, int Anomalies, int? Reference, int Critique, int Total);

    /// <summary>Comptages du jour compares a ceux d'un jour de reference (le plus proche anterieur ou egal).</summary>
    public static List<Ligne> Comparer(BaseDonnees db, DateTime jour, DateTime reference)
    {
        var duJour = db.Mesures.Find(m => m.Jour == jour).ToList();
        var anciennes = db.Mesures.Find(m => m.Jour <= reference && m.Jour >= reference.AddDays(-7)).ToList();
        return duJour.OrderBy(m => m.Cible).ThenBy(m => m.Categorie).Select(m =>
        {
            var r = anciennes.Where(a => a.Cible == m.Cible && a.Categorie == m.Categorie).OrderByDescending(a => a.Jour).FirstOrDefault();
            return new Ligne(m.Cible, m.Categorie, m.Anomalies, r?.Anomalies, m.Critique, m.Total);
        }).ToList();
    }

    /// <summary>
    /// Envoie les rapports du jour selon la frequence de chaque destinataire. manuel = bouton « Envoyer le rapport maintenant » :
    /// tous les destinataires recoivent le rapport quotidien, meme si les envois automatiques sont desactives.
    /// Le resultat est conserve (page Messagerie) et journalise ; en manuel, un echec est renvoye a l'appelant.
    /// </summary>
    public async Task EnvoyerAsync(Execution ex, CancellationToken ct, bool manuel = false)
    {
        var m = _db.LireMessagerie();
        void Noter(bool reussi, string resultat)
        {
            var x = _db.LireMessagerie();
            x.DernierRapportLe = DateTime.UtcNow; x.DernierRapportReussi = reussi; x.DernierRapportResultat = resultat;
            _db.EnregistrerMessagerie(x);
        }
        if (m.Abonnes.Count == 0) { Noter(false, "Aucun destinataire."); _journal.Ecrire("Rapports non envoyés", "aucun destinataire", MoteurAudit.Auteur); return; }
        if (!m.Active && !manuel)
        {
            Noter(false, "Envois désactivés : cliquez sur « Activer l'envoi des rapports ».");
            _journal.Ecrire("Rapports non envoyés", "envois désactivés (page Messagerie)", MoteurAudit.Auteur);
            return;
        }
        var p = _db.LireParametres();
        var jour = DateTime.Today;

        var hier = Comparer(_db, jour, jour.AddDays(-1));
        var totalJour = hier.Sum(l => l.Anomalies);
        var totalVeille = hier.Where(l => l.Reference is not null).Sum(l => l.Reference!.Value);
        var hausse = hier.Any(l => l.Reference is not null && l.Anomalies > l.Reference);

        var groupes = new Dictionary<string, (string Sujet, DateTime Reference, string Libelle)>();
        groupes[Frequences.Quotidienne] = ("rapport quotidien", jour.AddDays(-1), "la veille");
        if (jour.DayOfWeek == DayOfWeek.Monday) groupes[Frequences.Hebdomadaire] = ("synthèse de la semaine", jour.AddDays(-7), "il y a 7 jours");
        if (jour.Day == 1) groupes[Frequences.Mensuelle] = ("synthèse du mois", jour.AddMonths(-1), "il y a un mois");
        if (hausse) groupes[Frequences.SiHausse] = ("hausse des anomalies", jour.AddDays(-1), "la veille");
        if (manuel) { groupes.Clear(); groupes["*"] = ("rapport (envoi manuel)", jour.AddDays(-1), "la veille"); }

        var notes = new List<string>();
        List<Supervision.Alerte> alertes;
        var (cAl, uiAl) = (System.Globalization.CultureInfo.CurrentCulture, System.Globalization.CultureInfo.CurrentUICulture);
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.CurrentUICulture = new System.Globalization.CultureInfo("fr-FR");
            alertes = Supervision.Lire(_db, _t);
        }
        finally { System.Globalization.CultureInfo.CurrentCulture = cAl; System.Globalization.CultureInfo.CurrentUICulture = uiAl; }
        var jointes = Pieces(p, m, notes);
        var pieces = jointes.Count == 0 ? null : jointes;

        var envoyes = new List<string>();
        var echecs = new List<string>();
        foreach (var (frequence, g) in groupes)
        {
            var dest = m.Abonnes.Where(a => frequence == "*" || a.Frequence == frequence).Select(a => a.Adresse).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (dest.Count == 0) continue;
            var lignes = frequence == Frequences.Quotidienne || frequence == Frequences.SiHausse ? hier : Comparer(_db, jour, g.Reference);
            var texte = Rediger(p, ex, lignes, g.Libelle, jointes, notes, alertes);
            var sujet = $"Audit {p.NomOrganisation} - {g.Sujet} - {lignes.Sum(l => l.Anomalies)} anomalie(s)";
            var libelle = frequence == "*" ? "envoi manuel" : Frequences.Libelle(frequence);
            try
            {
                await _envoi.EnvoyerAsync(dest, sujet, texte, ct, pieces);
                envoyes.Add($"{libelle} ({dest.Count})");
                _journal.Ecrire("Rapport envoyé", $"{libelle} : {dest.Count} destinataire(s)", MoteurAudit.Auteur);
            }
            catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                // Un echec n'empeche pas les autres frequences de partir.
                echecs.Add($"{libelle} : {e.Message}");
                _journal.Ecrire("Échec de l'envoi d'un rapport", $"{libelle} : {e.Message}", MoteurAudit.Auteur);
            }
        }
        if (echecs.Count > 0) Noter(false, "Échec : " + string.Join(" ; ", echecs) + (envoyes.Count > 0 ? " — envoyés : " + string.Join(", ", envoyes) : ""));
        else if (envoyes.Count > 0) Noter(true, "Envoyé : " + string.Join(", ", envoyes));
        else
        {
            Noter(true, "Rien à envoyer aujourd'hui : aucun destinataire n'a une fréquence qui tombe ce jour (hebdomadaire le lundi, mensuelle le 1er, si hausse uniquement en cas de hausse).");
            _journal.Ecrire("Aucun rapport à envoyer aujourd'hui", "fréquences des destinataires", MoteurAudit.Auteur);
        }
        if (manuel && echecs.Count > 0) throw new EnvoiMail.EchecEnvoi(string.Join(" ; ", echecs));
    }

    private static string Rediger(Parametres p, Execution ex, List<Ligne> lignes, string libelleReference, List<EnvoiMail.PieceJointe> jointes, List<string> notes, List<Supervision.Alerte> alertes)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Audit du {ex.Debut.ToLocalTime():dd/MM/yyyy à HH:mm} : {Execution.Libelle(ex.Statut)}.");
        sb.AppendLine();
        sb.AppendLine($"Anomalies (évolution par rapport à {libelleReference}) :");
        foreach (var l in lignes)
        {
            var delta = l.Reference is null ? "nouveau" : (l.Anomalies - l.Reference.Value) switch { 0 => "=", > 0 and var x => $"+{x}", var x => x.ToString() };
            sb.AppendLine($"  - {l.Cible} / {l.Categorie} : {l.Anomalies} ({delta}), dont {l.Critique} critique(s), sur {l.Total}");
        }
        sb.AppendLine($"  Total : {lignes.Sum(l => l.Anomalies)}");
        if (alertes.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Alertes de fonctionnement :");
            foreach (var a in alertes) sb.AppendLine("  - " + a.Message);
        }
        var echecs = ex.Messages.Where(x => x.StartsWith("ÉCHEC")).ToList();
        if (echecs.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Cibles non auditées :");
            foreach (var e in echecs) sb.AppendLine("  - " + e[6..].Replace("« ", "").Replace(" »", ""));
        }
        if (jointes.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"En pièce jointe : {string.Join(", ", jointes.Select(x => x.Nom))}. Enregistrez la page HTML puis ouvrez-la dans un navigateur (Edge, Chrome) : "
                + "elle contient les filtres, les graphiques et le bouton de téléchargement du fichier CSV.");
        }
        foreach (var n in notes) { sb.AppendLine(); sb.AppendLine(n); }
        if (!string.IsNullOrEmpty(p.AdresseSite))
        {
            sb.AppendLine();
            sb.AppendLine($"Courbes et détail : https://{p.AdresseSite}/");
        }
        sb.AppendLine();
        sb.AppendLine("Message automatique de VigieAD (annuaire et serveurs de fichiers). Pour ne plus le recevoir, demandez à un administrateur de VigieAD.");
        return sb.ToString();
    }
}
