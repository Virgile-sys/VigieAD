using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using AuditPlateforme.Web.Data;
using Microsoft.Win32.SafeHandles;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Audit des permissions NTFS explicites (regles de Audit-PermissionsNTFS.ps1) avec le compte du serveur de fichiers.
/// Le compte n'est utilise que pour l'acces reseau (ouverture de session "NewCredentials") : le site ne prend
/// jamais l'identite de ce compte localement, et rien n'est modifie sur le serveur (lecture des ACL uniquement).
/// </summary>
[SupportedOSPlatform("windows")]
public static class CollecteNTFS
{
    public sealed record Resultat(Mesure Mesure, List<Anomalie> Anomalies, int Dossiers, List<string> Messages);

    [DllImport("advapi32.dll", EntryPoint = "LogonUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUser(string user, string? domain, string password, int type, int provider, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupAccountSid(string? system, byte[] sid, StringBuilder name, ref int cchName,
        StringBuilder domain, ref int cchDomain, out int use);

    private const int LOGON32_LOGON_NEW_CREDENTIALS = 9, LOGON32_PROVIDER_WINNT50 = 3;
    private const int MaxAnomaliesDetail = 20000;

    /// <summary>Execute une action avec les identifiants reseau du compte (sans changer l'identite locale).</summary>
    public static T AvecIdentifiants<T>(System.Net.NetworkCredential cred, Func<T> action)
    {
        var domaine = string.IsNullOrEmpty(cred.Domain) ? null : cred.Domain;
        if (!LogonUser(cred.UserName, domaine, cred.Password, LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, out var jeton))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Ouverture de session refusée pour le compte du serveur");
        using (jeton) return WindowsIdentity.RunImpersonated(jeton, action);
    }

    private sealed record InfoSid(string Nom, bool Systeme, List<string> Motifs);

    public static Resultat Collecter(ServeurFichiers s, Func<string, string?> netbiosDe, DateTime jour, CancellationToken ct)
    {
        var mesure = CollecteAD.NouvelleMesure(jour, s.Nom, Categories.Permissions);
        var anomalies = new List<Anomalie>();
        var messages = new List<string>();
        var cache = new Dictionary<string, InfoSid>();
        var conforme = s.DomaineConforme;
        var court = conforme.Split('.')[0];
        var netbios = netbiosDe(conforme);
        bool EstConforme(string dom) => dom.Equals(conforme, StringComparison.OrdinalIgnoreCase)
            || dom.Equals(court, StringComparison.OrdinalIgnoreCase)
            || (netbios is not null && dom.Equals(netbios, StringComparison.OrdinalIgnoreCase))
            || s.DomainesToleres.Any(t => dom.Equals(t, StringComparison.OrdinalIgnoreCase) || dom.Equals(t.Split('.')[0], StringComparison.OrdinalIgnoreCase));
        var serveurSid = s.Chemins.FirstOrDefault(c => c.StartsWith(@"\\"))?.TrimStart('\\').Split('\\')[0];
        var ignores = new[] { "$RECYCLE.BIN", "System Volume Information" };
        var dossiers = 0;
        var erreurs = 0;

        InfoSid Resoudre(SecurityIdentifier sid)
        {
            if (cache.TryGetValue(sid.Value, out var info)) return info;
            var motifs = new List<string>();
            string type, nom = sid.Value;
            var systeme = !sid.Value.StartsWith("S-1-5-21-");
            if (systeme) type = "Système";
            else
            {
                var bin = new byte[sid.BinaryLength];
                sid.GetBinaryForm(bin, 0);
                var n = new StringBuilder(512); var d = new StringBuilder(512); int cn = 512, cd = 512;
                if (!LookupAccountSid(serveurSid, bin, n, ref cn, d, ref cd, out var use))
                { type = "Inconnu"; motifs.Add("SID orphelin (compte supprimé ou contrôleur injoignable)"); }
                else
                {
                    type = use switch { 1 => "Utilisateur", 2 or 4 or 5 => "Groupe", 9 => "Ordinateur", _ => "Inconnu" };
                    if (type == "Utilisateur") motifs.Add("Utilisateur au lieu d'un groupe");
                    else if (type == "Ordinateur") motifs.Add("Compte ordinateur");
                    else if (type == "Inconnu") motifs.Add("Type de compte inconnu");
                    if (!EstConforme(d.ToString())) motifs.Add($"Compte d'un autre domaine « {d} »");
                    nom = $"{d}\\{n}";
                }
            }
            info = new InfoSid(nom, systeme, motifs);
            cache[sid.Value] = info;
            return info;
        }

        foreach (var cheminRacine in s.Chemins)
        {
            var racine = new DirectoryInfo(cheminRacine);
            if (!racine.Exists) { messages.Add($"Chemin inaccessible « {cheminRacine} »"); erreurs++; continue; }
            var pile = new Stack<(DirectoryInfo D, HashSet<string>? Parent)>();
            pile.Push((racine, null));
            while (pile.Count > 0)
            {
                ct.ThrowIfCancellationRequested();
                var (dossier, parent) = pile.Pop();
                var miennes = new HashSet<string>();
                try
                {
                    var acl = dossier.GetAccessControl(AccessControlSections.Access);
                    dossiers++;
                    foreach (FileSystemAccessRule regle in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                    {
                        var droits = regle.FileSystemRights.ToString();
                        if (int.TryParse(droits, out _)) continue; // ACE generique (heritage seul)
                        var sid = (SecurityIdentifier)regle.IdentityReference;
                        var signature = $"{sid.Value}|{droits}|{regle.AccessControlType}";
                        miennes.Add(signature);
                        if (parent?.Contains(signature) == true) continue; // deja vu sur le dossier parent
                        var info = Resoudre(sid);
                        if (info.Systeme) continue;
                        if (info.Motifs.Count == 0) { mesure.Total++; continue; }
                        var crit = info.Motifs.Any(m => m.StartsWith("Compte d'un autre domaine")) ? Criticites.Eleve : Criticites.Moyen;
                        CollecteAD.Compter(mesure, crit);
                        if (anomalies.Count < MaxAnomaliesDetail)
                            anomalies.Add(new Anomalie { Cible = s.Nom, Categorie = Categories.Permissions, Objet = dossier.FullName,
                                Criticite = crit, Score = crit == Criticites.Eleve ? 50 : 20,
                                Raisons = $"Compte « {info.Nom} », droits « {droits} », « {regle.AccessControlType} » ; {string.Join(" ; ", info.Motifs)}" });
                    }
                    foreach (var sous in dossier.EnumerateDirectories())
                        if (!ignores.Contains(sous.Name, StringComparer.OrdinalIgnoreCase)
                            && !sous.Attributes.HasFlag(FileAttributes.ReparsePoint))
                            pile.Push((sous, miennes));
                }
                catch (Exception e) when (e is UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
                {
                    erreurs++;
                    if (erreurs <= 20) messages.Add($"Dossier illisible « {dossier.FullName} » : « {e.Message} »");
                }
            }
        }
        if (erreurs > 20) messages.Add($"{erreurs} dossiers illisibles au total");
        return new Resultat(mesure, anomalies, dossiers, messages);
    }
}
