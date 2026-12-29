using System.Text;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Action conseillee pour un dossier en anomalie : textes en langage clair (francais, traduits a l'affichage) et commandes
/// icacls a faire lancer par un administrateur sur le serveur. VigieAD n'execute jamais rien : la page ne fait qu'afficher.
/// Seules les corrections sans risque de perte d'acces sont actives ; les autres sont en commentaire, a decommenter apres verification.
/// </summary>
public static class ConseilsNtfs
{
    public sealed record Conseil(string Texte, string? Effet);
    public sealed record Resultat(List<Conseil> Conseils, string? Script);

    private const string LibLargeControle = "Contrôle total ouvert à presque tout le monde";
    private const string LibLargeEcriture = "Écriture ouverte à presque tout le monde";
    private const string LibAutreDomaine = "Accès donné à un compte d'un autre domaine";
    private const string LibOrphelin = "Droit laissé à un compte supprimé";
    private const string LibUtilisateur = "Droit donné directement à un utilisateur";
    private const string LibOrdinateur = "Droit donné à un compte ordinateur";

    /// <summary>
    /// Texte entre apostrophes pour PowerShell (aucune expansion de variable). PowerShell accepte aussi les apostrophes
    /// typographiques comme delimiteurs : elles sont doublees de la meme facon (nom de compte ou de dossier « d’equipe »).
    /// </summary>
    private static string Ps(string v)
    {
        var sb = new System.Text.StringBuilder("'");
        foreach (var c in v) { sb.Append(c); if (c is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B') sb.Append(c); }
        return sb.Append('\'').ToString();
    }

    /// <summary>Compte pour icacls : SID precede de « * », sinon le nom tel que resolu par le serveur.</summary>
    private static string Compte(string c) => c.StartsWith("S-1-", StringComparison.Ordinal) ? "*" + c : c;

    private static bool Sur(string v) => v.Length > 0 && v.Length <= 1000 && !v.Any(char.IsControl);

    public static Resultat Construire(DossierNtfs d, string? cheminLocal, Func<string, ComptesNtfs.Vue> decrire, Func<string, string> texte)
    {
        var conseils = new List<Conseil>();
        var actives = new List<string>();
        var commentees = new List<string>();
        var chemin = cheminLocal is not null && Sur(cheminLocal) ? cheminLocal : null;
        foreach (var a in d.Aces.Where(a => a.Criticite != "").DistinctBy(a => (a.Compte, a.Libelle, a.Type)))
        {
            if (!Sur(a.Compte)) continue;
            var vue = decrire(a.Compte);
            var qui = texte(vue.Nom);
            var retrait = $"icacls {Ps(chemin ?? "")} /remove:{(a.Type == "Deny" ? "d" : "g")} {Ps(Compte(a.Compte))}";
            switch (a.Libelle)
            {
                case LibLargeControle or LibLargeEcriture when a.Type == "Allow":
                    conseils.Add(new($"Retirer le droit de « {qui} » et ne lui redonner que la lecture : personne ne perd la lecture, seuls les groupes métier gardent l'écriture.",
                        $"Effet : « {qui} » passe de « {EnregistrementNtfs.DroitsLisibles(a.Droits)} » à « Lecture et exécution » sur ce dossier et ce qui en hérite. Vérifiez d'abord qu'un groupe métier a bien l'écriture."));
                    actives.Add(retrait);
                    actives.Add($"icacls {Ps(chemin ?? "")} /grant {Ps(Compte(a.Compte) + ":(OI)(CI)RX")}");
                    break;
                // SID non resolu par le serveur : ne le dire supprime que si VigieAD l'a verifie dans son domaine.
                case LibOrphelin when vue.Info is { Type: "Supprime", Nom.Length: 0 }:
                    conseils.Add(new($"Retirer « {qui} » : VigieAD a vérifié dans son domaine que ce compte n'existe plus, le droit ne sert à personne.", $"Effet : l'entrée « {qui} » disparaît de ce dossier. Aucun compte existant ne perd d'accès."));
                    actives.Add(retrait);
                    break;
                case LibOrphelin when vue.Nom == "Domaine inconnu":
                    conseils.Add(new($"Vérifier d'où vient ce SID (domaine inconnu de VigieAD), puis le retirer s'il ne sert plus (commande en commentaire).",
                        $"Effet si appliqué : l'entrée « {a.Compte} » disparaît de ce dossier."));
                    commentees.Add(retrait);
                    break;
                case LibOrphelin:
                    conseils.Add(new($"« {qui} » existe ou peut exister dans un domaine audité : le serveur de fichiers ne sait simplement pas le résoudre (relation d'approbation, DNS). Ne le retirer que s'il n'a plus besoin d'accès (commande en commentaire).",
                        $"Effet si appliqué : « {qui} » perd tous ses droits explicites sur ce dossier."));
                    commentees.Add(retrait);
                    break;
                case LibAutreDomaine:
                    conseils.Add(new($"Vérifier que « {qui} » doit garder cet accès. Sinon, retirer le droit (commande en commentaire, à activer après vérification).",
                        $"Effet si appliqué : « {qui} » perd tous ses droits explicites sur ce dossier."));
                    commentees.Add(retrait);
                    break;
                case LibUtilisateur:
                    conseils.Add(new($"Donner ce droit à un groupe plutôt qu'à « {qui} » : ajoutez la personne au groupe, donnez le droit au groupe, puis retirez le droit nominatif (commande en commentaire).",
                        $"Effet si appliqué : « {qui} » perd ses droits explicites sur ce dossier ; il garde ceux de ses groupes."));
                    commentees.Add(retrait);
                    break;
                case LibOrdinateur:
                    conseils.Add(new($"Vérifier qu'un service tourne bien sous le compte ordinateur « {qui} ». Sinon, retirer le droit (commande en commentaire).",
                        $"Effet si appliqué : « {qui} » perd ses droits explicites sur ce dossier."));
                    commentees.Add(retrait);
                    break;
                default:
                    conseils.Add(new($"Vérifier à quoi correspond « {qui} » avant toute modification.", null));
                    break;
            }
        }
        if (chemin is null || (actives.Count == 0 && commentees.Count == 0)) return new(conseils, null);

        var parent = chemin.TrimEnd('\\');
        var i = parent.LastIndexOf('\\');
        parent = i <= 2 ? parent[..Math.Min(parent.Length, 2)] + "\\" : parent[..i];
        var fichier = $"vigiead-acl-{DateTime.Now:yyyyMMdd-HHmmss}.txt";
        var sb = new StringBuilder();
        sb.AppendLine($"# VigieAD: corrections for {chemin}");
        sb.AppendLine("# Run in an elevated PowerShell on the file server. Read each line before running it.");
        sb.AppendLine("# 1. Back up the current permissions of this folder");
        sb.AppendLine($"icacls {Ps(chemin)} /save \"$env:TEMP\\{fichier}\"");
        if (actives.Count > 0)
        {
            sb.AppendLine("# 2. Corrections");
            foreach (var l in actives) sb.AppendLine(l);
        }
        if (commentees.Count > 0)
        {
            sb.AppendLine("# To run only after checking (remove the leading #):");
            foreach (var l in commentees) sb.AppendLine("# " + l);
        }
        sb.AppendLine("# Undo: restores the permissions saved in step 1");
        sb.Append($"# icacls {Ps(parent)} /restore \"$env:TEMP\\{fichier}\"");
        return new(conseils, sb.ToString());
    }
}
