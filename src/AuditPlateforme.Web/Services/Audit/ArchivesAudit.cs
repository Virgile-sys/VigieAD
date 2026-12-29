using System.IO.Compression;
using AuditPlateforme.Web.Data;
using LiteDB;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Archives des audits detailles : a chaque audit, l'etat complet d'une cible (utilisateurs, parc, Entra ID, dossiers NTFS)
/// est garde compresse, selon la conservation de sa categorie (Parametres.Archives, desactivee par defaut).
/// Les pages, compteurs, mails et exports ne lisent jamais les archives : seulement le dernier audit.
/// </summary>
public static class ArchivesAudit
{
    public const int MaxJours = 3650, MaxMo = 100_000;

    public static ReglageArchive Reglage(Parametres p, string categorie)
        => p.Archives is not null && p.Archives.TryGetValue(categorie, out var r) && r is not null ? r : new ReglageArchive();

    /// <summary>Archive l'etat d'une cible. Un echec n'interrompt jamais l'audit (une entree au journal le signale).</summary>
    public static void Archiver<T>(BaseDonnees db, string categorie, string cible, IReadOnlyCollection<T> elements)
    {
        try
        {
            var r = Reglage(db.LireParametres(), categorie);
            if (r.Jours <= 0) return;
            var a = new ArchiveAudit { Categorie = categorie, Cible = cible, Nombre = elements.Count };
            a.Fichier = $"$/archives/{categorie}/{a.Id}";
            using (var flux = new MemoryStream())
            {
                using (var gz = new GZipStream(flux, CompressionLevel.Optimal, leaveOpen: true))
                using (var w = new BinaryWriter(gz))
                {
                    foreach (var e in elements)
                    {
                        var octets = BsonSerializer.Serialize(db.Mapper.ToDocument(e));
                        w.Write(octets.Length);
                        w.Write(octets);
                    }
                }
                a.Octets = flux.Length;
                flux.Position = 0;
                db.Fichiers.Upload(a.Fichier, $"{categorie}-{a.Id}.bin", flux);
            }
            db.Archives.Insert(a);
            Plafonner(db, categorie, r);
        }
        catch (Exception e) when (e is LiteException or IOException or InvalidOperationException or NotSupportedException)
        {
            db.AjouterEvenement(new EvenementJournal { Utilisateur = "(VigieAD)", Action = "Archivage d'audit en échec", Detail = $"{CategoriesArchive.Libelle(categorie)} « {cible} » : {e.GetType().Name}" });
        }
    }

    /// <summary>Relit le contenu d'une archive (consultation / export).</summary>
    public static List<T> Lire<T>(BaseDonnees db, ArchiveAudit a)
    {
        var liste = new List<T>(a.Nombre);
        using var flux = new MemoryStream();
        db.Fichiers.Download(a.Fichier, flux);
        flux.Position = 0;
        using var gz = new GZipStream(flux, CompressionMode.Decompress);
        using var r = new BinaryReader(gz);
        for (var i = 0; i < a.Nombre; i++)
        {
            var n = r.ReadInt32();
            if (n is < 0 or > 16 * 1024 * 1024) throw new InvalidDataException("Archive altérée.");
            liste.Add(db.Mapper.ToObject<T>(BsonSerializer.Deserialize(r.ReadBytes(n))));
        }
        return liste;
    }

    public static void Supprimer(BaseDonnees db, ArchiveAudit a)
    {
        db.Fichiers.Delete(a.Fichier);
        db.Archives.Delete(a.Id);
    }

    /// <summary>Taille maximale : les archives les plus anciennes de la categorie partent les premieres.</summary>
    private static int Plafonner(BaseDonnees db, string categorie, ReglageArchive r)
    {
        if (r.MaxMo <= 0) return 0;
        var max = (long)r.MaxMo * 1024 * 1024;
        var liste = db.Archives.Find(x => x.Categorie == categorie).OrderByDescending(x => x.Le).ToList();
        long total = 0; var n = 0;
        foreach (var a in liste)
        {
            total += a.Octets;
            if (total > max) { Supprimer(db, a); n++; }
        }
        return n;
    }

    /// <summary>Applique la conservation de chaque categorie (duree, puis taille). Categorie desactivee : toutes ses archives sont supprimees.</summary>
    public static int Purger(BaseDonnees db)
    {
        var p = db.LireParametres();
        var n = 0;
        foreach (var c in CategoriesArchive.Toutes)
        {
            var r = Reglage(p, c);
            var limite = r.Jours <= 0 ? DateTime.MaxValue : DateTime.UtcNow.AddDays(-r.Jours);
            foreach (var a in db.Archives.Find(x => x.Categorie == c && x.Le < limite).ToList()) { Supprimer(db, a); n++; }
            n += Plafonner(db, c, r);
        }
        // Contenus orphelins (coupure pendant un archivage) : jamais laisses dans la base.
        var connus = db.Archives.FindAll().Select(x => x.Fichier).ToHashSet(StringComparer.Ordinal);
        foreach (var f in db.Fichiers.Find(x => x.Id.StartsWith("$/archives/")).Select(x => x.Id).ToList())
            if (!connus.Contains(f)) db.Fichiers.Delete(f);
        if (n > 0) db.ViderCacheTailles();
        return n;
    }

    public static (int N, long Octets) Taille(BaseDonnees db, string? categorie = null)
    {
        var l = categorie is null ? db.Archives.FindAll() : db.Archives.Find(x => x.Categorie == categorie);
        int n = 0; long o = 0;
        foreach (var a in l) { n++; o += a.Octets; }
        return (n, o);
    }
}
