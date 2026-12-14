// Agent de la plateforme d'audit : lecture des permissions NTFS explicites (privilege de sauvegarde),
// puis envoi signe (HMAC-SHA256) des resultats a la plateforme en HTTPS. Ne modifie rien sur le serveur.
// Compile par Add-Type (Windows PowerShell 5.1, C# 5).
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace AuditAgent
{
    public static class Outils
    {
        private static string _empreinte = "";

        /// <summary>Accepte un certificat valide (chaine + nom) ou, a defaut, celui dont l'empreinte est epinglee.</summary>
        public static void Initialiser(string empreinte)
        {
            _empreinte = (empreinte ?? "").Replace(" ", "").ToUpperInvariant();
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            ServicePointManager.ServerCertificateValidationCallback = Valider;
        }

        private static bool Valider(object expediteur, X509Certificate cert, X509Chain chaine, SslPolicyErrors erreurs)
        {
            if (erreurs == SslPolicyErrors.None) return true;
            if (cert == null || _empreinte.Length != 40) return false;
            var c2 = new X509Certificate2(cert);
            return string.Equals(c2.Thumbprint, _empreinte, StringComparison.OrdinalIgnoreCase);
        }

        public static string Requete(string url, string methode, string corps, Dictionary<string, string> entetes)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = methode;
            req.Timeout = 300000;
            req.ReadWriteTimeout = 300000;
            req.AllowAutoRedirect = false;
            req.Proxy = null;
            if (entetes != null) foreach (var e in entetes) req.Headers[e.Key] = e.Value;
            if (corps != null)
            {
                var octets = Encoding.UTF8.GetBytes(corps);
                req.ContentType = "application/json; charset=utf-8";
                req.ContentLength = octets.Length;
                using (var s = req.GetRequestStream()) s.Write(octets, 0, octets.Length);
            }
            try
            {
                using (var rep = (HttpWebResponse)req.GetResponse())
                using (var lecteur = new StreamReader(rep.GetResponseStream(), Encoding.UTF8))
                    return lecteur.ReadToEnd();
            }
            catch (WebException ex)
            {
                var rep = ex.Response as HttpWebResponse;
                if (rep == null) throw;
                using (var lecteur = new StreamReader(rep.GetResponseStream(), Encoding.UTF8))
                    throw new InvalidOperationException("La plateforme a répondu " + (int)rep.StatusCode + " : " + lecteur.ReadToEnd());
            }
        }

        public static void EcrireCle(string chemin, string cleBase64)
        {
            var cle = Convert.FromBase64String(cleBase64);
            File.WriteAllBytes(chemin, ProtectedData.Protect(cle, Encoding.UTF8.GetBytes("AuditPlateforme-Agent"), DataProtectionScope.LocalMachine));
        }

        public static byte[] LireCle(string chemin)
        {
            return ProtectedData.Unprotect(File.ReadAllBytes(chemin), Encoding.UTF8.GetBytes("AuditPlateforme-Agent"), DataProtectionScope.LocalMachine);
        }

        public static string Hex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            foreach (var x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        /// <summary>Signature : HMAC-SHA256(cle, horodatage + "\n" + SHA256(corps) en hexadecimal).</summary>
        public static string EnvoyerSigne(string url, string serveur, byte[] cle, string corps)
        {
            var horodatage = ((long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds).ToString();
            string empreinteCorps;
            using (var sha = SHA256.Create()) empreinteCorps = Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(corps)));
            string signature;
            using (var h = new HMACSHA256(cle)) signature = Hex(h.ComputeHash(Encoding.UTF8.GetBytes(horodatage + "\n" + empreinteCorps)));
            var entetes = new Dictionary<string, string>();
            entetes["X-Agent-Serveur"] = serveur;
            entetes["X-Agent-Horodatage"] = horodatage;
            entetes["X-Agent-Signature"] = signature;
            return Requete(url, "POST", corps, entetes);
        }

        public static string Json(string s)
        {
            if (s == null) return "null";
            var sb = new StringBuilder(s.Length + 2);
            sb.Append('"');
            foreach (var c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    default:
                        if (c < 0x20 || c == '<' || c == '>' || c == '&' || c == '\u2028' || c == '\u2029') sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }
    }

    public static class Scan
    {
        private const uint READ_CONTROL = 0x20000, FILE_LIST_DIRECTORY = 0x1, SYNCHRONIZE = 0x100000;
        private const uint FILE_SHARE_ALL = 0x7, OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const int FileFullDirectoryInfo = 14, FileFullDirectoryRestartInfo = 15;
        private const int ERROR_NO_MORE_FILES = 18;
        private const int MaxDetail = 20000;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string nom, uint acces, uint partage, IntPtr secu, uint creation, uint drapeaux, IntPtr modele);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle h, int classe, IntPtr tampon, uint taille);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint GetSecurityInfo(Microsoft.Win32.SafeHandles.SafeFileHandle h, int type, uint infos, IntPtr proprietaire, IntPtr groupe, IntPtr dacl, IntPtr sacl, out IntPtr descripteur);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityDescriptorLength(IntPtr descripteur);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr p);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr processus, uint acces, out IntPtr jeton);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupPrivilegeValue(string systeme, string nom, out long luid);

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct TokenPrivilege { public uint Nombre; public long Luid; public uint Attributs; }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr jeton, bool toutDesactiver, ref TokenPrivilege nouveau, uint taille, IntPtr ancien, IntPtr tailleAncien);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr h);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupAccountSid(string systeme, byte[] sid, StringBuilder nom, ref int cchNom, StringBuilder domaine, ref int cchDomaine, out int usage);

        /// <summary>Active SeBackupPrivilege dans le jeton du processus (le compte doit le detenir).</summary>
        public static void ActiverSauvegarde()
        {
            IntPtr jeton;
            if (!OpenProcessToken(GetCurrentProcess(), 0x20 | 0x8, out jeton)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                long luid;
                if (!LookupPrivilegeValue(null, "SeBackupPrivilege", out luid)) throw new Win32Exception(Marshal.GetLastWin32Error());
                var tp = new TokenPrivilege { Nombre = 1, Luid = luid, Attributs = 2 };
                AdjustTokenPrivileges(jeton, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                var erreur = Marshal.GetLastWin32Error();
                if (erreur != 0) throw new InvalidOperationException("Privilège de sauvegarde non détenu par ce compte (erreur " + erreur + ").");
            }
            finally { CloseHandle(jeton); }
        }

        private static string Long(string chemin)
        {
            if (chemin.StartsWith(@"\\?\")) return chemin;
            if (chemin.StartsWith(@"\\")) return @"\\?\UNC\" + chemin.Substring(2);
            return @"\\?\" + chemin;
        }

        private static Microsoft.Win32.SafeHandles.SafeFileHandle Ouvrir(string chemin)
        {
            var h = CreateFile(Long(chemin), READ_CONTROL | FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            return h;
        }

        private static RawSecurityDescriptor Descripteur(Microsoft.Win32.SafeHandles.SafeFileHandle h)
        {
            IntPtr sd;
            var r = GetSecurityInfo(h, 1, 4, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd);
            if (r != 0) throw new Win32Exception((int)r);
            try
            {
                var octets = new byte[GetSecurityDescriptorLength(sd)];
                Marshal.Copy(sd, octets, 0, octets.Length);
                return new RawSecurityDescriptor(octets, 0);
            }
            finally { LocalFree(sd); }
        }

        private static List<string> SousDossiers(Microsoft.Win32.SafeHandles.SafeFileHandle h)
        {
            var noms = new List<string>();
            const int taille = 64 * 1024;
            var tampon = Marshal.AllocHGlobal(taille);
            try
            {
                var classe = FileFullDirectoryRestartInfo;
                while (true)
                {
                    if (!GetFileInformationByHandleEx(h, classe, tampon, taille))
                    {
                        var e = Marshal.GetLastWin32Error();
                        if (e == ERROR_NO_MORE_FILES) break;
                        throw new Win32Exception(e);
                    }
                    classe = FileFullDirectoryInfo;
                    var decalage = 0;
                    while (true)
                    {
                        var entree = IntPtr.Add(tampon, decalage);
                        var suivant = Marshal.ReadInt32(entree, 0);
                        var attributs = (uint)Marshal.ReadInt32(entree, 56);
                        var longueur = Marshal.ReadInt32(entree, 60);
                        var nom = Marshal.PtrToStringUni(IntPtr.Add(entree, 68), longueur / 2);
                        if ((attributs & 0x10) != 0 && (attributs & 0x400) == 0 && nom != "." && nom != "..") noms.Add(nom);
                        if (suivant == 0) break;
                        decalage += suivant;
                    }
                }
            }
            finally { Marshal.FreeHGlobal(tampon); }
            return noms;
        }

        private sealed class InfoSid { public string Nom; public bool Systeme; public List<string> Motifs; }

        /// <summary>Parcourt les racines et renvoie le JSON a envoyer a la plateforme.</summary>
        public static string Executer(string[] racines, string[] conformes, string machine)
        {
            ActiverSauvegarde();
            var cache = new Dictionary<string, InfoSid>();
            var ignores = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "$RECYCLE.BIN", "System Volume Information" };
            var conf = new HashSet<string>(conformes, StringComparer.OrdinalIgnoreCase);
            var dossiers = 0; var conformesNb = 0; var anomaliesNb = 0; var erreurs = 0;
            var detail = new StringBuilder();
            var nbDetail = 0;
            var messages = new List<string>();

            foreach (var racine in racines)
            {
                var pile = new Stack<KeyValuePair<string, HashSet<string>>>();
                pile.Push(new KeyValuePair<string, HashSet<string>>(racine.TrimEnd('\\') + (racine.EndsWith(":\\") ? "\\" : ""), null));
                while (pile.Count > 0)
                {
                    var courant = pile.Pop();
                    var chemin = courant.Key;
                    var parent = courant.Value;
                    var miennes = new HashSet<string>();
                    try
                    {
                        using (var h = Ouvrir(chemin))
                        {
                            var sd = Descripteur(h);
                            dossiers++;
                            if (sd.DiscretionaryAcl != null)
                            {
                                foreach (GenericAce ace in sd.DiscretionaryAcl)
                                {
                                    var ca = ace as CommonAce;
                                    if (ca == null || (ca.AceFlags & AceFlags.Inherited) != 0) continue;
                                    var droits = ((FileSystemRights)ca.AccessMask).ToString();
                                    int ignore;
                                    if (int.TryParse(droits, out ignore)) continue;
                                    var type = ca.AceQualifier == AceQualifier.AccessDenied ? "Deny" : "Allow";
                                    var signature = ca.SecurityIdentifier.Value + "|" + droits + "|" + type;
                                    miennes.Add(signature);
                                    if (parent != null && parent.Contains(signature)) continue;
                                    var info = Resoudre(ca.SecurityIdentifier, cache, conf);
                                    if (info.Systeme) continue;
                                    if (info.Motifs.Count == 0) { conformesNb++; continue; }
                                    anomaliesNb++;
                                    if (nbDetail < MaxDetail)
                                    {
                                        if (nbDetail > 0) detail.Append(',');
                                        detail.Append("{\"o\":").Append(Outils.Json(chemin.Length > 1000 ? chemin.Substring(0, 1000) : chemin))
                                              .Append(",\"c\":").Append(Outils.Json(info.Nom))
                                              .Append(",\"d\":").Append(Outils.Json(droits))
                                              .Append(",\"t\":").Append(Outils.Json(type))
                                              .Append(",\"m\":[");
                                        for (var i = 0; i < info.Motifs.Count; i++) { if (i > 0) detail.Append(','); detail.Append(Outils.Json(info.Motifs[i])); }
                                        detail.Append("]}");
                                        nbDetail++;
                                    }
                                }
                            }
                            foreach (var sous in SousDossiers(h))
                                if (!ignores.Contains(sous)) pile.Push(new KeyValuePair<string, HashSet<string>>(Path.Combine(chemin, sous), miennes));
                        }
                    }
                    catch (Exception e)
                    {
                        erreurs++;
                        if (messages.Count < 20) messages.Add("Dossier illisible « " + chemin + " » : « " + e.Message + " »");
                    }
                }
            }
            if (erreurs > 20) messages.Add(erreurs + " dossiers illisibles au total");

            var json = new StringBuilder();
            json.Append("{\"v\":1,\"machine\":").Append(Outils.Json(machine))
                .Append(",\"dossiers\":").Append(dossiers)
                .Append(",\"conformes\":").Append(conformesNb)
                .Append(",\"anomaliesTotal\":").Append(anomaliesNb)
                .Append(",\"erreurs\":").Append(erreurs)
                .Append(",\"messages\":[");
            for (var i = 0; i < messages.Count; i++) { if (i > 0) json.Append(','); json.Append(Outils.Json(messages[i])); }
            json.Append("],\"anomalies\":[").Append(detail).Append("]}");
            return json.ToString();
        }

        private static InfoSid Resoudre(SecurityIdentifier sid, Dictionary<string, InfoSid> cache, HashSet<string> conformes)
        {
            InfoSid info;
            if (cache.TryGetValue(sid.Value, out info)) return info;
            info = new InfoSid { Nom = sid.Value, Motifs = new List<string>() };
            info.Systeme = !sid.Value.StartsWith("S-1-5-21-");
            if (!info.Systeme)
            {
                var bin = new byte[sid.BinaryLength];
                sid.GetBinaryForm(bin, 0);
                var n = new StringBuilder(512); var d = new StringBuilder(512); int cn = 512, cd = 512, usage;
                if (!LookupAccountSid(null, bin, n, ref cn, d, ref cd, out usage)) info.Motifs.Add("ORPHELIN");
                else
                {
                    var type = usage == 1 ? "U" : (usage == 2 || usage == 4 || usage == 5) ? "G" : usage == 9 ? "O" : "I";
                    if (type == "U") info.Motifs.Add("UTILISATEUR");
                    else if (type == "O") info.Motifs.Add("ORDINATEUR");
                    else if (type == "I") info.Motifs.Add("INCONNU");
                    var dom = d.ToString();
                    if (!conformes.Contains(dom)) info.Motifs.Add("AUTRE_DOMAINE:" + dom);
                    info.Nom = dom + "\\" + n;
                }
            }
            cache[sid.Value] = info;
            return info;
        }
    }
}
