using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Resultat d'un scan NTFS, commun a l'agent (v1 et v2) et a la lecture a distance. Les motifs sont des codes :
/// les textes affiches sont construits ici, l'agent ne peut pas injecter de message libre dans les raisons.
/// </summary>
public sealed class ResultatNtfs
{
    public int Dossiers { get; set; }
    public int Erreurs { get; set; }
    public int Conformes { get; set; }
    public int AnomaliesTotal { get; set; }
    public List<string> Messages { get; } = new();
    public List<Partage> Partages { get; } = new();
    public List<Element> Elements { get; } = new();

    public sealed record Partage(string Nom, string Chemin, int Dossiers);
    public sealed record Ace(string Compte, string Droits, string Type, List<string> Codes);
    public sealed record Element(string Chemin, int Partage, bool HeritageCoupe, List<Ace> Aces);
}

public static class EnregistrementNtfs
{
    public const int MaxAnomaliesDetail = 20000;
    public const int MaxDossiers = 50000;

    private static string Borne(string? v, int max) => v is null ? "" : v.Length <= max ? v : v[..max];

    /// <summary>Texte (francais, traduit a l'affichage) d'un code de motif ; null si le code est inconnu.</summary>
    public static string? Motif(string code) => code switch
    {
        "UTILISATEUR" => "Utilisateur au lieu d'un groupe",
        "ORDINATEUR" => "Compte ordinateur",
        "INCONNU" => "Type de compte inconnu",
        "ORPHELIN" => "SID orphelin (compte supprimé ou contrôleur injoignable)",
        "LARGE_ECRITURE" => "Écriture accordée à un groupe très large (tout le domaine, tout le monde...)",
        "LARGE_CONTROLE" => "Contrôle total ou gestion des autorisations accordés à un groupe très large",
        _ when code.StartsWith("AUTRE_DOMAINE:") => $"Compte d'un autre domaine « {Borne(code["AUTRE_DOMAINE:".Length..], 64)} »",
        _ => null,
    };

    /// <summary>Libelle court, en langage clair, de l'anomalie la plus grave d'une entree.</summary>
    public static string Libelle(IReadOnlyCollection<string> codes)
    {
        if (codes.Contains("LARGE_CONTROLE")) return "Contrôle total ouvert à presque tout le monde";
        if (codes.Contains("LARGE_ECRITURE")) return "Écriture ouverte à presque tout le monde";
        if (codes.Any(c => c.StartsWith("AUTRE_DOMAINE:"))) return "Accès donné à un compte d'un autre domaine";
        if (codes.Contains("ORPHELIN")) return "Droit laissé à un compte supprimé";
        if (codes.Contains("UTILISATEUR")) return "Droit donné directement à un utilisateur";
        if (codes.Contains("ORDINATEUR")) return "Droit donné à un compte ordinateur";
        if (codes.Contains("INCONNU")) return "Droit donné à un compte de type inconnu";
        return "";
    }

    /// <summary>Motifs dont la criticite se regle (Criticites > Criticite serveurs de fichiers), avec la valeur par defaut.</summary>
    public static readonly IReadOnlyList<(string Cle, string Libelle, string Defaut)> MotifsReglables = new[]
    {
        ("LARGE_CONTROLE", "Contrôle total ou gestion des autorisations accordés à un groupe très large", Criticites.Critique),
        ("LARGE_ECRITURE", "Écriture accordée à un groupe très large (tout le domaine, tout le monde...)", Criticites.Eleve),
        ("AUTRE_DOMAINE", "Compte d'un autre domaine", Criticites.Eleve),
        ("ORPHELIN", "SID orphelin (compte supprimé ou contrôleur injoignable)", Criticites.Moyen),
        ("UTILISATEUR", "Utilisateur au lieu d'un groupe", Criticites.Moyen),
        ("ORDINATEUR", "Compte ordinateur", Criticites.Moyen),
        ("INCONNU", "Type de compte inconnu", Criticites.Moyen),
    };
    /// <summary>Choix proposes : "" = motif ignore (ni anomalie ni comptage).</summary>
    public static readonly string[] ChoixNtfs = { Criticites.Critique, Criticites.Eleve, Criticites.Moyen, "" };

    private static string Cle(string code) => code.StartsWith("AUTRE_DOMAINE:", StringComparison.Ordinal) ? "AUTRE_DOMAINE" : code;

    public static string CriticiteMotif(string code, Parametres? p)
    {
        var cle = Cle(code);
        if (p is not null && p.CriticitesNtfs.TryGetValue(cle, out var v) && ChoixNtfs.Contains(v)) return v;
        return MotifsReglables.FirstOrDefault(x => x.Cle == cle).Defaut ?? Criticites.Moyen;
    }

    /// <summary>Criticite la plus haute des motifs retenus (motifs ignores exclus) ; null si tous sont ignores.</summary>
    public static (string Criticite, int Score)? Gravite(IReadOnlyCollection<string> codes, Parametres? p = null)
    {
        var crits = codes.Select(c => CriticiteMotif(c, p)).Where(c => c != "").ToList();
        if (crits.Contains(Criticites.Critique)) return (Criticites.Critique, 80);
        if (crits.Contains(Criticites.Eleve)) return (Criticites.Eleve, 50);
        if (crits.Count > 0) return (Criticites.Moyen, 20);
        return null;
    }

    private static int Rang(string c) => c switch { Criticites.Critique => 3, Criticites.Eleve => 2, Criticites.Moyen => 1, _ => 0 };

    /// <summary>Droits NTFS lisibles : « Modify, Synchronize » devient « Modification ».</summary>
    public static string DroitsLisibles(string droits)
    {
        var morceaux = droits.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Where(x => x != "Synchronize").ToList();
        if (morceaux.Count == 0) morceaux.Add("Synchronize");
        return string.Join(", ", morceaux.Select(m => m switch
        {
            "FullControl" => "Contrôle total", "Modify" => "Modification", "ReadAndExecute" => "Lecture et exécution", "Read" => "Lecture",
            "Write" => "Écriture", "ListDirectory" => "Liste du dossier", "ReadData" => "Lecture des données", "CreateFiles" => "Création de fichiers",
            "CreateDirectories" => "Création de dossiers", "Delete" => "Suppression", "DeleteSubdirectoriesAndFiles" => "Suppression du contenu",
            "ChangePermissions" => "Modification des autorisations", "TakeOwnership" => "Appropriation", "Traverse" => "Traverser",
            "ReadPermissions" => "Lecture des autorisations", "AppendData" => "Ajout de données", "Synchronize" => "Synchroniser", _ => m,
        }));
    }

    /// <summary>Chemin affiche : UNC du partage quand il est connu, sinon chemin local.</summary>
    private static string Affiche(string serveur, ResultatNtfs.Partage? p, string chemin)
    {
        if (p is null || p.Chemin.Length == 0 || p.Nom.Contains(':') || !chemin.StartsWith(p.Chemin.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return chemin;
        return @"\\" + serveur + @"\" + p.Nom + chemin[p.Chemin.TrimEnd('\\').Length..];
    }

    private static string Signature(string chemin, AceNtfs a) => $"{chemin}|{a.Compte}|{a.Droits}|{a.Type}";

    /// <summary>
    /// Chemin local sur le serveur (pour les commandes icacls) : le chemin affiche est l'UNC du partage quand il est connu.
    /// Null si le chemin local est inconnu (partage sans chemin local, lecture a distance).
    /// </summary>
    public static string? CheminLocal(DossierNtfs d, ScanNtfs? scan)
    {
        static bool Local(string c) => c.Length >= 3 && char.IsAsciiLetter(c[0]) && c[1] == ':' && c[2] == '\\';
        if (Local(d.Chemin)) return d.Chemin;
        var prefixe = @"\\" + d.Serveur + @"\" + d.Partage;
        var p = scan?.Partages.FirstOrDefault(x => x.Nom.Equals(d.Partage, StringComparison.OrdinalIgnoreCase));
        if (p is null || !Local(p.Chemin) || !d.Chemin.StartsWith(prefixe, StringComparison.OrdinalIgnoreCase)) return null;
        var reste = d.Chemin[prefixe.Length..];
        if (reste.Length > 0 && reste[0] != '\\') return null;
        return p.Chemin.TrimEnd('\\') + reste;
    }

    /// <summary>Remplace le dernier scan du serveur : anomalies, dossiers detailles, resume par partage et mesure du jour.</summary>
    public static Mesure Enregistrer(BaseDonnees db, ServeurFichiers s, ResultatNtfs r, string declenchement)
    {
        var jour = DateTime.Now.Date;
        var reglages = db.LireParametres();
        var mesure = CollecteAD.NouvelleMesure(jour, s.Nom, Categories.Permissions);
        mesure.Total = Math.Max(0, r.Conformes);
        var anomalies = new List<Anomalie>();
        var dossiers = new List<DossierNtfs>();
        var resumes = r.Partages.Select(p => new PartageNtfs { Nom = Borne(p.Nom, 200), Chemin = Borne(p.Chemin, 1000), Dossiers = Math.Max(0, p.Dossiers) }).ToList();
        var detaillees = 0;
        // Anomalies du scan precedent : celles qui n'y figuraient pas sont marquees « Nouveau » (rien au premier scan du serveur).
        var nomServeur = s.Nom;
        HashSet<string>? connues = null;
        if (db.ScansNtfs.FindById(nomServeur) is not null)
            connues = new HashSet<string>(db.Dossiers.Find(x => x.Serveur == nomServeur)
                .SelectMany(x => x.Aces.Where(a => a.Criticite != "").Select(a => Signature(x.Chemin, a))), StringComparer.OrdinalIgnoreCase);
        var nouvelles = 0;

        foreach (var el in r.Elements.Take(MaxDossiers))
        {
            var partage = el.Partage >= 0 && el.Partage < r.Partages.Count ? r.Partages[el.Partage] : null;
            var resume = el.Partage >= 0 && el.Partage < resumes.Count ? resumes[el.Partage] : null;
            var chemin = Borne(Affiche(s.Nom, partage, Borne(el.Chemin, 1000)), 1200);
            var d = new DossierNtfs { Serveur = s.Nom, Partage = resume?.Nom ?? "", Chemin = chemin, HeritageCoupe = el.HeritageCoupe };
            foreach (var a in el.Aces.Take(200))
            {
                var codes = a.Codes.Take(5).Where(c => Motif(c) is not null && CriticiteMotif(c, reglages) != "").ToList();
                var ace = new AceNtfs { Compte = Borne(a.Compte, 200), Droits = Borne(a.Droits, 200), Type = a.Type == "Deny" ? "Deny" : "Allow" };
                if (codes.Count > 0)
                {
                    var (crit, score) = Gravite(codes, reglages)!.Value;
                    ace.Criticite = crit;
                    ace.Motifs = codes.Select(c => Motif(c)!).ToList();
                    ace.Libelle = Libelle(codes);
                    if (connues is not null && !connues.Contains(Signature(chemin, ace))) { ace.Nouveau = true; d.Nouvelles++; nouvelles++; }
                    d.Anomalies++;
                    if (Rang(crit) > Rang(d.CriticiteMax)) { d.CriticiteMax = crit; d.Score = score; }
                    if (resume is not null)
                    {
                        resume.Anomalies++;
                        if (crit == Criticites.Critique) resume.Critique++; else if (crit == Criticites.Eleve) resume.Eleve++; else resume.Moyen++;
                    }
                    CollecteAD.Compter(mesure, crit);
                    detaillees++;
                    if (anomalies.Count < MaxAnomaliesDetail)
                        anomalies.Add(new Anomalie
                        {
                            Cible = s.Nom, Categorie = Categories.Permissions, Objet = chemin, Criticite = crit, Score = score,
                            Raisons = $"Compte « {ace.Compte} », droits « {ace.Droits} », « {ace.Type} » ; {string.Join(" ; ", ace.Motifs)}",
                        });
                }
                d.Aces.Add(ace);
            }
            if (resume is not null) resume.DossiersExplicites++;
            dossiers.Add(d);
        }
        // Anomalies au-dela du detail transmis : comptees comme « Moyen » pour que la courbe reste juste.
        var restantes = Math.Max(0, r.AnomaliesTotal - detaillees);
        mesure.Total += restantes; mesure.Anomalies += restantes; mesure.Moyen += restantes;

        db.Mesures.Upsert(mesure);
        var nom = s.Nom;
        db.Anomalies.DeleteMany(a => a.Cible == nom && a.Categorie == Categories.Permissions);
        if (anomalies.Count > 0) db.Anomalies.InsertBulk(anomalies);
        db.Dossiers.DeleteMany(x => x.Serveur == nom);
        if (dossiers.Count > 0) db.Dossiers.InsertBulk(dossiers);
        ArchivesAudit.Archiver(db, CategoriesArchive.Fichiers, nom, dossiers);
        db.ScansNtfs.Upsert(new ScanNtfs
        {
            Id = s.Nom, Le = DateTime.UtcNow, Declenchement = declenchement, Dossiers = Math.Max(0, r.Dossiers), Erreurs = Math.Max(0, r.Erreurs),
            DossiersDetailles = dossiers.Count, Nouvelles = nouvelles, Tronque = r.Elements.Count > MaxDossiers || restantes > 0, Partages = resumes,
        });
        return mesure;
    }
}
