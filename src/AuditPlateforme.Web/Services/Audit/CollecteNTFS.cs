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

    [DllImport("advapi32.dll", EntryPoint = "LogonUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUser(string user, string? domain, string password, int type, int provider, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupAccountSid(string? system, byte[] sid, StringBuilder name, ref int cchName,
        StringBuilder domain, ref int cchDomain, out int use);

    private const int LOGON32_LOGON_NEW_CREDENTIALS = 9, LOGON32_PROVIDER_WINNT50 = 3;

    /// <summary>Execute une action avec les identifiants reseau du compte (sans changer l'identite locale).</summary>
    public static T AvecIdentifiants<T>(System.Net.NetworkCredential cred, Func<T> action)
    {
        var domaine = string.IsNullOrEmpty(cred.Domain) ? null : cred.Domain;
        if (!LogonUser(cred.UserName, domaine, cred.Password, LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, out var jeton))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Ouverture de session refusée pour le compte du serveur");
        using (jeton) return WindowsIdentity.RunImpersonated(jeton, action);
    }

    private sealed record InfoSid(string Nom, bool Systeme, bool Large, List<string> Codes);

    // Memes regles que l'agent (AuditAgent.cs) : codes de motif traduits par EnregistrementNtfs.
    private static readonly HashSet<string> LargesConnus = new() { "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-7", "S-1-5-32-546", "S-1-5-2" };
    private static bool EstLarge(string sid) => LargesConnus.Contains(sid)
        || (sid.StartsWith("S-1-5-21-") && (sid.EndsWith("-513") || sid.EndsWith("-514") || sid.EndsWith("-515")));
    private const int Controle = 0x40000 | 0x80000 | 0x10000000;
    private const int Ecriture = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000000;

    /// <summary>Lecture a distance des chemins UNC configures (compte du serveur). Partage = deuxieme segment du chemin UNC.</summary>
    public static ResultatNtfs Collecter(ServeurFichiers s, Func<string, string?> netbiosDe, CancellationToken ct)
    {
        var r = new ResultatNtfs();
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

        InfoSid Resoudre(SecurityIdentifier sid)
        {
            if (cache.TryGetValue(sid.Value, out var info)) return info;
            var codes = new List<string>();
            var nom = sid.Value;
            var large = EstLarge(sid.Value);
            var systeme = !sid.Value.StartsWith("S-1-5-21-") && !large;
            if (!systeme)
            {
                var bin = new byte[sid.BinaryLength];
                sid.GetBinaryForm(bin, 0);
                var n = new StringBuilder(512); var d = new StringBuilder(512); int cn = 512, cd = 512;
                if (!LookupAccountSid(serveurSid, bin, n, ref cn, d, ref cd, out var use)) { if (!large) codes.Add("ORPHELIN"); }
                else
                {
                    nom = d.Length > 0 ? $"{d}\\{n}" : n.ToString();
                    if (sid.Value.StartsWith("S-1-5-21-"))
                    {
                        if (use == 1) codes.Add("UTILISATEUR");
                        else if (use == 9) codes.Add("ORDINATEUR");
                        else if (use is not (2 or 4 or 5)) codes.Add("INCONNU");
                        var dom = d.ToString();
                        if (!EstConforme(dom) && !(serveurSid is not null && dom.Equals(serveurSid.Split('.')[0], StringComparison.OrdinalIgnoreCase))) codes.Add("AUTRE_DOMAINE:" + dom);
                    }
                }
            }
            info = new InfoSid(nom, systeme, large, codes);
            cache[sid.Value] = info;
            return info;
        }

        for (var ip = 0; ip < s.Chemins.Count; ip++)
        {
            var cheminRacine = s.Chemins[ip];
            var m = System.Text.RegularExpressions.Regex.Match(cheminRacine, @"^\\\\[^\\]+\\([^\\]+)");
            var racine = new DirectoryInfo(cheminRacine);
            var nbDossiers = 0;
            if (!racine.Exists) { r.Messages.Add($"Chemin inaccessible « {cheminRacine} »"); r.Erreurs++; r.Partages.Add(new(m.Success ? m.Groups[1].Value : cheminRacine, cheminRacine, 0)); continue; }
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
                    r.Dossiers++; nbDossiers++;
                    var aces = new List<ResultatNtfs.Ace>();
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
                        var codes = new List<string>(info.Codes);
                        var masque = (int)regle.FileSystemRights;
                        if (info.Large && regle.AccessControlType == AccessControlType.Allow)
                        {
                            if ((masque & Controle) != 0) codes.Add("LARGE_CONTROLE");
                            else if ((masque & Ecriture) != 0) codes.Add("LARGE_ECRITURE");
                        }
                        if (codes.Count == 0) r.Conformes++; else r.AnomaliesTotal++;
                        aces.Add(new(info.Nom, droits, regle.AccessControlType == AccessControlType.Deny ? "Deny" : "Allow", codes));
                    }
                    var coupe = acl.AreAccessRulesProtected;
                    if ((aces.Count > 0 || coupe) && r.Elements.Count < EnregistrementNtfs.MaxDossiers)
                        r.Elements.Add(new(dossier.FullName, ip, coupe, aces));
                    foreach (var sous in dossier.EnumerateDirectories())
                        if (!ignores.Contains(sous.Name, StringComparer.OrdinalIgnoreCase)
                            && !sous.Attributes.HasFlag(FileAttributes.ReparsePoint))
                            pile.Push((sous, miennes));
                }
                catch (Exception e) when (e is UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
                {
                    r.Erreurs++;
                    if (r.Erreurs <= 20) r.Messages.Add($"Dossier illisible « {dossier.FullName} » : « {e.Message} »");
                }
            }
            // Chemin UNC : affiche tel quel (le partage n'est pas reconverti).
            r.Partages.Add(new(m.Success ? m.Groups[1].Value : cheminRacine, "", nbDossiers));
        }
        if (r.Erreurs > 20) r.Messages.Add($"{r.Erreurs} dossiers illisibles au total");
        return r;
    }
}
