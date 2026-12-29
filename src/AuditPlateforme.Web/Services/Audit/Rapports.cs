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
    private readonly record struct Choix(bool Utilisateurs, bool Ordinateurs, bool ServeursFichiers, bool Entra);

    private List<EnvoiMail.PieceJointe> Pieces(Parametres p, Choix m, List<string> notes)
    {
        var pieces = new List<EnvoiMail.PieceJointe>();
        if (!m.Ordinateurs && !m.Utilisateurs && !m.ServeursFichiers && !m.Entra) return pieces;
        var (c, ui) = (System.Globalization.CultureInfo.CurrentCulture, System.Globalization.CultureInfo.CurrentUICulture);
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.CurrentUICulture = Traducteur.CultureServeur;
            var depuis = DateTime.Today.AddDays(-90);
            var mesures = _db.Mesures.Find(x => x.Jour >= depuis).ToList();
            void Ajouter(string nom, byte[] octets, string libelle)
            {
                if (pieces.Sum(x => x.Contenu.Length) + octets.Length > EnvoiMail.TailleMaxPieces)
                    notes.Add($"{libelle} non joint (trop volumineux pour un mail) : exportez-le depuis la plateforme.");
                else pieces.Add(new EnvoiMail.PieceJointe(nom, "text/html", octets));
            }
            if (m.Ordinateurs && ExportParc.PourRapport(_db) is { Count: > 0 } postes)
            {
                var domaines = postes.Select(x => x.Cible).Distinct().OrderBy(x => x).ToList();
                Ajouter(ExportParc.NomFichier("html", domaines),
                    System.Text.Encoding.UTF8.GetBytes(ExportParc.Html(postes, _t, p.NomOrganisation, _t["ordinateurs activés"], domaines, mesures)), "Parc informatique");
            }
            if (m.Utilisateurs && ExportUtilisateurs.PourRapport(_db) is { Count: > 0 } comptes)
            {
                var domaines = comptes.Select(x => x.Cible).Distinct().OrderBy(x => x).ToList();
                Ajouter(ExportUtilisateurs.NomFichier("html", domaines),
                    System.Text.Encoding.UTF8.GetBytes(ExportUtilisateurs.Html(comptes, _t, new ClassementComptes(p).Configure, p.NomOrganisation, _t["comptes activés"], domaines, mesures)), "Liste des utilisateurs");
            }
            if (m.ServeursFichiers && _db.Serveurs.Find(x => x.Actif).Select(x => x.Nom).Where(n => _db.ScansNtfs.FindById(n) is not null).OrderBy(n => n).ToList() is { Count: > 0 } serveurs)
                Ajouter(ExportNtfs.NomFichier(serveurs), System.Text.Encoding.UTF8.GetBytes(ExportNtfs.Html(_db, serveurs, _t, p.NomOrganisation)), "Rapport des serveurs de fichiers");
            if (m.Entra && _db.ComptesEntra.Count() > 0)
            {
                var comptesEntra = ExportEntra.PourRapport(_db);
                var locataire = _db.ComptesEntra.FindAll().Select(x => x.Cible).FirstOrDefault() ?? p.AuditEntraNom;
                var anomaliesLocataire = _db.Anomalies.Find(a => a.Categorie == Categories.EntraID && a.Objet == "(locataire)").ToList();
                Ajouter(ExportEntra.NomFichier("html"), System.Text.Encoding.UTF8.GetBytes(ExportEntra.Html(comptesEntra, anomaliesLocataire, _t, p, locataire, mesures)), "Rapport Entra ID");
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
            System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.CurrentUICulture = Traducteur.CultureServeur;
            alertes = Supervision.Lire(_db, _t);
        }
        finally { System.Globalization.CultureInfo.CurrentCulture = cAl; System.Globalization.CultureInfo.CurrentUICulture = uiAl; }
        // Pieces jointes propres a chaque destinataire : un mail par combinaison, pieces generees une seule fois.
        var cache = new Dictionary<Choix, (List<EnvoiMail.PieceJointe> Pieces, List<string> Notes)>();
        (List<EnvoiMail.PieceJointe> Pieces, List<string> Notes) PiecesDe(Choix choix)
        {
            if (!cache.TryGetValue(choix, out var r)) { var n = new List<string>(notes); r = (Pieces(p, choix, n), n); cache[choix] = r; }
            return r;
        }

        var envoyes = new List<string>();
        var echecs = new List<string>();
        foreach (var (frequence, g) in groupes)
        {
            // Une adresse presente sur plusieurs lignes de la meme frequence recoit un seul mail, avec toutes ses pieces jointes.
            var abonnes = m.Abonnes.Where(a => frequence == "*" || a.Frequence == frequence)
                .GroupBy(a => a.Adresse, StringComparer.OrdinalIgnoreCase)
                .Select(x => new Abonne { Adresse = x.First().Adresse, JoindreUtilisateurs = x.Any(a => a.JoindreUtilisateurs), JoindreOrdinateurs = x.Any(a => a.JoindreOrdinateurs), JoindreServeursFichiers = x.Any(a => a.JoindreServeursFichiers), JoindreEntra = x.Any(a => a.JoindreEntra) })
                .ToList();
            if (abonnes.Count == 0) continue;
            var lignes = frequence == Frequences.Quotidienne || frequence == Frequences.SiHausse ? hier : Comparer(_db, jour, g.Reference);
            var sujet = string.Format(Traducteur.Serveur("Audit {0} - {1} - {2} anomalie(s)"), p.NomOrganisation, Traducteur.Serveur(g.Sujet), lignes.Sum(l => l.Anomalies));
            var libelle = frequence == "*" ? "envoi manuel" : Frequences.Libelle(frequence);
            try
            {
                foreach (var lot in abonnes.GroupBy(a => new Choix(a.JoindreUtilisateurs, a.JoindreOrdinateurs, a.JoindreServeursFichiers, a.JoindreEntra)))
                {
                    var (jointes, notesLot) = PiecesDe(lot.Key);
                    var dest = lot.Select(a => a.Adresse).ToList();
                    await _envoi.EnvoyerAsync(dest, sujet, Rediger(p, ex, lignes, Traducteur.Serveur(g.Libelle), jointes, notesLot, alertes), ct, jointes.Count == 0 ? null : jointes);
                }
                envoyes.Add($"{libelle} : {abonnes.Count} destinataire(s)");
                _journal.Ecrire("Rapport envoyé", $"{libelle} : {abonnes.Count} destinataire(s)", MoteurAudit.Auteur);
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
        // Corps du mail dans la langue de la plateforme (Parametres > Langue par defaut).
        static string S(string fr, params object?[] args) => string.Format(Traducteur.CultureServeur, Traducteur.Serveur(fr), args);
        var sb = new StringBuilder();
        var debut = ex.Debut.ToLocalTime();
        sb.AppendLine(S("Audit du {0} à {1} : {2}.", debut.ToString("dd/MM/yyyy"), debut.ToString("HH:mm"), Traducteur.Serveur(Execution.Libelle(ex.Statut))));
        sb.AppendLine();
        sb.AppendLine(S("Anomalies (évolution par rapport à {0}) :", libelleReference));
        foreach (var l in lignes)
        {
            var delta = l.Reference is null ? Traducteur.Serveur("nouveau") : (l.Anomalies - l.Reference.Value) switch { 0 => "=", > 0 and var x => $"+{x}", var x => x.ToString() };
            sb.AppendLine("  - " + S("{0} / {1} : {2} ({3}), dont {4} critique(s), sur {5}", l.Cible, Traducteur.Serveur(l.Categorie), l.Anomalies, delta, l.Critique, l.Total));
        }
        sb.AppendLine("  " + S("Total : {0}", lignes.Sum(l => l.Anomalies)));
        if (alertes.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine(S("Alertes de fonctionnement :"));
            foreach (var a in alertes) sb.AppendLine("  - " + Traducteur.LibreServeur(a.Message));
        }
        var echecs = ex.Messages.Where(x => x.StartsWith("ÉCHEC")).ToList();
        if (echecs.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine(S("Cibles non auditées :"));
            foreach (var e in echecs) sb.AppendLine("  - " + Traducteur.LibreServeur(e[6..]).Replace("« ", "").Replace(" »", ""));
        }
        if (jointes.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine(S("En pièce jointe : {0}. Enregistrez la page HTML puis ouvrez-la dans un navigateur (Edge, Chrome) : elle contient les filtres, les graphiques et le bouton de téléchargement du fichier CSV.",
                string.Join(", ", jointes.Select(x => x.Nom))));
        }
        foreach (var n in notes) { sb.AppendLine(); sb.AppendLine(Traducteur.LibreServeur(n)); }
        if (!string.IsNullOrEmpty(p.AdresseSite))
        {
            sb.AppendLine();
            sb.AppendLine(S("Courbes et détail : {0}", $"https://{p.AdresseSite}/"));
        }
        sb.AppendLine();
        sb.AppendLine(S("Message automatique de VigieAD (annuaire et serveurs de fichiers). Pour ne plus le recevoir, demandez à un administrateur de VigieAD."));
        return sb.ToString();
    }
}
