// VigieAD file server agent: reads explicit NTFS permissions (backup privilege), then sends the signed
// (HMAC-SHA256) results to the platform over HTTPS. Changes nothing on the server.
// Compiled once at install time (Add-Type -OutputAssembly, Windows PowerShell 5.1, C# 5) into AuditAgent.dll.
// The platform only sends "scan now" and a simple configuration, validated here: never code or commands.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace AuditAgent
{
    public static class Outils
    {
        public const string Version = "1.3.1";

        /// <summary>
        /// Accepts only a valid certificate: trusted by this machine (domain PKI), exact DNS name, not expired.
        /// No exception (no self-signed certificate, no IP address, no pinned thumbprint).
        /// </summary>
        public static void Initialiser()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            ServicePointManager.ServerCertificateValidationCallback = Valider;
        }

        private static bool Valider(object expediteur, X509Certificate cert, X509Chain chaine, SslPolicyErrors erreurs)
        {
            if (erreurs != SslPolicyErrors.None) Diagnostiquer(cert, chaine, erreurs);
            // Strict check unchanged: the diagnosis only explains the refusal, it never accepts a certificate.
            return erreurs == SslPolicyErrors.None;
        }

        /// <summary>Cause of the last refused certificate: "autorite" (unknown CA), "nom" (DNS name), "date" (expired), "autre". Null if none.</summary>
        public static string TlsCause;
        /// <summary>Unknown authority: its name, and its SHA-1 thumbprint when the platform sent it (as shown by Windows and certutil).</summary>
        public static string TlsAutorite;
        public static string TlsAutoriteEmpreinte;
        /// <summary>Missing authority: its key identifier (Authority Key Identifier of the last certificate), equal to the
        /// "Subject Key Identifier" of the right root. Two roots can share the same name: the identifier tells them apart.</summary>
        public static string TlsAutoriteCle;
        private static string _tlsTexte;

        /// <summary>keyIdentifier [0] of the Authority Key Identifier extension (2.5.29.35), in hexadecimal, or null.</summary>
        private static string IdentifiantAutorite(X509Certificate2 c)
        {
            foreach (var e in c.Extensions)
            {
                if (e.Oid == null || e.Oid.Value != "2.5.29.35") continue;
                var d = e.RawData;
                // SEQUENCE { [0] keyIdentifier ... }: 30 len 80 len bytes (short length form, as for every 20-byte identifier).
                if (d.Length > 4 && d[0] == 0x30 && d[2] == 0x80 && d[3] + 4 <= d.Length)
                    return BitConverter.ToString(d, 4, d[3]).Replace("-", " ").ToLowerInvariant();
            }
            return null;
        }

        private static void Diagnostiquer(X509Certificate cert, X509Chain chaine, SslPolicyErrors erreurs)
        {
            TlsCause = "autre"; TlsAutorite = null; TlsAutoriteEmpreinte = null; TlsAutoriteCle = null;
            var c2 = cert == null ? null : new X509Certificate2(cert);
            var texte = new StringBuilder();
            if ((erreurs & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) { _tlsTexte = "the platform sent no certificate."; return; }
            if ((erreurs & SslPolicyErrors.RemoteCertificateChainErrors) != 0 && chaine != null)
            {
                foreach (var s in chaine.ChainStatus)
                {
                    if (s.Status == X509ChainStatusFlags.UntrustedRoot || s.Status == X509ChainStatusFlags.PartialChain)
                    {
                        TlsCause = "autorite";
                        var dernier = chaine.ChainElements.Count > 0 ? chaine.ChainElements[chaine.ChainElements.Count - 1].Certificate : c2;
                        // Root sent by the platform (UntrustedRoot): its own name and thumbprint. Missing root (PartialChain): the issuer of the last certificate known.
                        var racineEnvoyee = s.Status == X509ChainStatusFlags.UntrustedRoot && dernier != null && dernier.Subject == dernier.Issuer;
                        TlsAutorite = dernier == null ? "?" : racineEnvoyee ? dernier.Subject : dernier.Issuer;
                        if (racineEnvoyee) TlsAutoriteEmpreinte = dernier.Thumbprint;
                        else if (dernier != null) TlsAutoriteCle = IdentifiantAutorite(dernier);
                        texte.Append("this server does not trust the certification authority \"").Append(TlsAutorite).Append("\" that issued it");
                        if (TlsAutoriteEmpreinte != null) texte.Append(" (thumbprint ").Append(TlsAutoriteEmpreinte).Append(')');
                        else if (TlsAutoriteCle != null) texte.Append(" (key identifier ").Append(TlsAutoriteCle).Append(')');
                        texte.Append(". ");
                        break;
                    }
                    if (s.Status == X509ChainStatusFlags.NotTimeValid)
                    {
                        TlsCause = "date";
                        texte.Append("the certificate is expired or not yet valid");
                        if (c2 != null) texte.Append(" (valid from ").Append(c2.NotBefore.ToString("yyyy-MM-dd")).Append(" to ").Append(c2.NotAfter.ToString("yyyy-MM-dd")).Append(", clock of this server: ").Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm")).Append(')');
                        texte.Append(". ");
                        break;
                    }
                }
                if (TlsCause == "autre")
                    foreach (var s in chaine.ChainStatus) texte.Append(s.Status).Append(": ").Append((s.StatusInformation ?? "").Trim()).Append(' ');
            }
            if ((erreurs & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
            {
                if (TlsCause == "autre") TlsCause = "nom";
                texte.Append(texte.Length > 0 ? "It also does not cover the address used (certificate issued to: " : "the certificate does not cover the address used (certificate issued to: ").Append(c2 != null ? c2.GetNameInfo(X509NameType.DnsName, false) : "?").Append("). ");
            }
            if (c2 != null) texte.Append("Certificate: ").Append(c2.Subject).Append(", issued by ").Append(c2.Issuer).Append('.');
            _tlsTexte = texte.ToString().Trim();
        }

        public sealed class Reponse
        {
            public string Corps;
            public string Signature;
        }

        private static Reponse Envoyer(string url, string methode, string corps, Dictionary<string, string> entetes, int delai)
        {
            // GET/HEAD: never a body (.NET Framework refuses it; PowerShell turns $null into "" for a string parameter).
            var octets = corps != null && methode != "GET" && methode != "HEAD" ? Encoding.UTF8.GetBytes(corps) : null;
            return EnvoyerOctets(url, methode, octets, false, entetes, delai);
        }

        private static Reponse EnvoyerOctets(string url, string methode, byte[] octets, bool gzip, Dictionary<string, string> entetes, int delai)
        {
            TlsCause = null; TlsAutorite = null; TlsAutoriteEmpreinte = null; TlsAutoriteCle = null; _tlsTexte = null;
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = methode;
            req.Timeout = delai;
            req.ReadWriteTimeout = delai;
            req.AllowAutoRedirect = false;
            req.Proxy = null;
            if (entetes != null) foreach (var e in entetes) req.Headers[e.Key] = e.Value;
            if (octets != null)
            {
                if (gzip) req.Headers["Content-Encoding"] = "gzip";
                req.ContentType = "application/json; charset=utf-8";
                req.ContentLength = octets.Length;
                using (var s = req.GetRequestStream()) s.Write(octets, 0, octets.Length);
            }
            try
            {
                using (var rep = (HttpWebResponse)req.GetResponse())
                using (var lecteur = new StreamReader(rep.GetResponseStream(), Encoding.UTF8))
                    return new Reponse { Corps = Borner(lecteur, 65536), Signature = rep.Headers["X-Plateforme-Signature"] };
            }
            catch (WebException ex)
            {
                var rep = ex.Response as HttpWebResponse;
                if (rep == null && _tlsTexte != null)
                    throw new InvalidOperationException("The network works, but the platform certificate is refused (" + url + "): " + _tlsTexte, ex);
                if (rep == null) throw new InvalidOperationException("Platform unreachable (" + url + "): " + ex.Status + " - " + ex.Message, ex);
                string brut;
                using (var lecteur = new StreamReader(rep.GetResponseStream(), Encoding.UTF8)) brut = Borner(lecteur, 20000);
                throw new InvalidOperationException(DecrireErreur(url, (int)rep.StatusCode, brut, octets == null ? 0 : octets.Length, gzip));
            }
        }

        /// <summary>Detailed error message: HTTP code (and IIS sub-status), probable cause, size sent, error page text without HTML.</summary>
        public static string DecrireErreur(string url, int statut, string brut, int taille, bool gzip)
        {
            var texte = Regex.Replace(Regex.Replace(brut ?? "", "<(script|style)[^>]*>.*?</\\1>", " ", RegexOptions.Singleline | RegexOptions.IgnoreCase), "<[^>]+>", " ");
            texte = WebUtility.HtmlDecode(Regex.Replace(texte, "\\s+", " ")).Trim();
            var m = Regex.Match(texte, "(?:HTTP Error|Erreur HTTP)\\s+(\\d{3}\\.\\d+)", RegexOptions.IgnoreCase);
            var code = m.Success ? m.Groups[1].Value : statut.ToString();
            var page = brut != null && brut.IndexOf("<html", StringComparison.OrdinalIgnoreCase) >= 0;
            string cause;
            if (code == "404.13" || statut == 413)
                cause = "the request is larger than the maximum size accepted by the platform (IIS maxAllowedContentLength / Kestrel limit). Update VigieAD and the agent (compressed upload), or reduce the scanned folders.";
            else if (code.StartsWith("404") && page)
                cause = "IIS answered instead of VigieAD: the address does not reach the application, or IIS request filtering blocked the request (see the IIS log of the platform for the sub-status).";
            else if (statut == 404)
                cause = "VigieAD does not know this address or this server (agent revoked or server deleted?): reinstall the agent.";
            else if (statut == 401 || statut == 403)
                cause = "VigieAD refused the signature: agent revoked or reinstalled elsewhere, or the clock of this server differs from the platform by more than 5 minutes.";
            else if (statut == 429)
                cause = "too many requests: VigieAD limits the agents' calls, the next run will retry.";
            else if (statut >= 500)
                cause = "error inside VigieAD or IIS (application stopped, IIS pool down?): check the VigieAD logs on the platform.";
            else cause = "unexpected answer.";
            var t = new StringBuilder();
            t.Append("The platform answered HTTP ").Append(code).Append(" to ").Append(new Uri(url).AbsolutePath).Append(": ").Append(cause);
            if (taille > 0) t.Append(" Data sent: ").Append((taille / 1048576.0).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture)).Append(" MB").Append(gzip ? " (compressed)" : "").Append('.');
            if (texte.Length > 0) t.Append(" Server text: \"").Append(texte.Length > 400 ? texte.Substring(0, 400) + "..." : texte).Append('"');
            return t.ToString();
        }

        private static string Borner(StreamReader lecteur, int max)
        {
            var tampon = new char[max];
            var n = lecteur.ReadBlock(tampon, 0, max);
            return new string(tampon, 0, n);
        }

        /// <summary>Unsigned request (installation: reachability test and enrollment with the single-use code).</summary>
        public static string Requete(string url, string methode, string corps, Dictionary<string, string> entetes)
        {
            return Envoyer(url, methode, corps, entetes, 300000).Corps;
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

        private static string Sha(string s)
        {
            using (var sha = SHA256.Create()) return Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(s ?? "")));
        }

        private static string Hmac(byte[] cle, string texte)
        {
            using (var h = new HMACSHA256(cle)) return Hex(h.ComputeHash(Encoding.UTF8.GetBytes(texte)));
        }

        private static bool Egal(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            var d = 0;
            for (var i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }

        /// <summary>
        /// Signed request (protocol v2). Signed string: v2|METHOD|path|serverId|timestamp|nonce|sha256(body).
        /// The reply must carry the platform signature: HMAC(key, "rep|" + nonce + "|" + timestamp + "|" + sha256(reply)).
        /// </summary>
        public static string EnvoyerSigne(string urlBase, string chemin, string serveur, byte[] cle, string corps, int delai)
        {
            var horodatage = ((long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds).ToString();
            var alea = new byte[16];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(alea);
            var nonce = Hex(alea);
            // Large uploads (scan results) are gzip-compressed: the signature covers the bytes sent, checked before any decompression.
            var octets = Encoding.UTF8.GetBytes(corps ?? "");
            var gzip = octets.Length > 262144;
            if (gzip)
            {
                using (var ms = new MemoryStream())
                {
                    using (var z = new GZipStream(ms, CompressionMode.Compress, true)) z.Write(octets, 0, octets.Length);
                    octets = ms.ToArray();
                }
            }
            string empreinte;
            using (var sha = SHA256.Create()) empreinte = Hex(sha.ComputeHash(octets));
            var signature = Hmac(cle, "v2|POST|" + chemin + "|" + serveur + "|" + horodatage + "|" + nonce + "|" + empreinte);
            var entetes = new Dictionary<string, string>();
            entetes["X-Agent-Serveur"] = serveur;
            entetes["X-Agent-Horodatage"] = horodatage;
            entetes["X-Agent-Nonce"] = nonce;
            entetes["X-Agent-Signature"] = signature;
            var r = EnvoyerOctets(urlBase.TrimEnd('/') + chemin, "POST", octets, gzip, entetes, delai);
            var attendu = Hmac(cle, "rep|" + nonce + "|" + horodatage + "|" + Sha(r.Corps));
            if (!Egal(attendu, (r.Signature ?? "").ToLowerInvariant()))
                throw new InvalidOperationException("Platform reply not signed or altered: ignored.");
            return r.Corps;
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

    /// <summary>A root folder to scan, attached to a share (display name).</summary>
    public sealed class Racine
    {
        public string Chemin;
        public string Partage;
    }

    /// <summary>Server shares and validation of the paths received from the platform.</summary>
    public static class Partages
    {
        // System or technical shares never scanned in automatic mode.
        private static readonly HashSet<string> Speciaux = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ADMIN$", "IPC$", "PRINT$", "SYSVOL", "NETLOGON", "CertEnroll", "REMINST", "WsusContent", "UpdateServicesPackages",
            "WSUSTemp", "SCCMContentLib$", "SMS_DP$", "SMSPKGD$", "SMSSIG$", "FAX$"
        };
        private static readonly Regex Lecteur = new Regex(@"^[A-Za-z]\$$");
        private static readonly Regex CheminLocal = new Regex(@"^[A-Za-z]:\\([^\\/:*?""<>|\x00-\x1f]+\\?)*$");

        public sealed class Partage
        {
            public string Nom;
            public string Chemin;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegCreateKeyEx(UIntPtr cle, string sousCle, int reserve, string classe, int options, int acces, IntPtr secu,
            out Microsoft.Win32.SafeHandles.SafeRegistryHandle resultat, out int disposition);

        private static readonly UIntPtr HKEY_LOCAL_MACHINE = new UIntPtr(0x80000002u);
        private const string CleShares = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Shares";

        /// <summary>Disk shares of the server, read from the registry (readable without admin rights, otherwise with the backup privilege).</summary>
        public static List<Partage> Lister()
        {
            Microsoft.Win32.RegistryKey cle = null;
            try { cle = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(CleShares, false); }
            catch (System.Security.SecurityException) { cle = null; }
            catch (UnauthorizedAccessException) { cle = null; }
            if (cle == null)
            {
                Scan.ActiverSauvegarde();
                Microsoft.Win32.SafeHandles.SafeRegistryHandle h;
                int disposition;
                // REG_OPTION_BACKUP_RESTORE (4): opened under the backup privilege, KEY_READ.
                var r = RegCreateKeyEx(HKEY_LOCAL_MACHINE, CleShares, 0, null, 4, 0x20019, IntPtr.Zero, out h, out disposition);
                if (r != 0) throw new Win32Exception(r, "Cannot read the shares");
                cle = Microsoft.Win32.RegistryKey.FromHandle(h);
            }
            var liste = new List<Partage>();
            using (cle)
            {
                foreach (var nom in cle.GetValueNames())
                {
                    var lignes = cle.GetValue(nom) as string[];
                    if (lignes == null) continue;
                    string chemin = null, type = null;
                    foreach (var l in lignes)
                    {
                        if (l.StartsWith("Path=", StringComparison.OrdinalIgnoreCase)) chemin = l.Substring(5);
                        else if (l.StartsWith("Type=", StringComparison.OrdinalIgnoreCase)) type = l.Substring(5);
                    }
                    // Type 0 = disk share (printers and IPC are excluded).
                    if (type != "0" || string.IsNullOrEmpty(chemin)) continue;
                    liste.Add(new Partage { Nom = nom, Chemin = chemin });
                }
            }
            return liste;
        }

        private static string Normaliser(string chemin)
        {
            var c = chemin.TrimEnd('\\');
            return c.Length == 2 ? c + "\\" : c;
        }

        private static bool Sous(string chemin, string parent)
        {
            var p = Normaliser(parent).TrimEnd('\\') + "\\";
            var c = Normaliser(chemin).TrimEnd('\\') + "\\";
            return c.StartsWith(p, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>System locations never scanned, even if the platform asks for them.</summary>
        public static List<string> Interdits()
        {
            var l = new List<string>();
            foreach (var v in new[] { Environment.GetEnvironmentVariable("SystemRoot"), Environment.GetEnvironmentVariable("ProgramFiles"),
                Environment.GetEnvironmentVariable("ProgramFiles(x86)"), Environment.GetEnvironmentVariable("ProgramData") })
                if (!string.IsNullOrEmpty(v)) l.Add(Normaliser(v));
            // User profiles as a whole (not only AppData): folder from ProfileList, else SystemDrive\Users.
            var profils = LireRegistre(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "ProfilesDirectory");
            if (string.IsNullOrEmpty(profils))
            {
                var sd = Environment.GetEnvironmentVariable("SystemDrive");
                if (!string.IsNullOrEmpty(sd)) profils = sd.TrimEnd('\\') + "\\Users";
            }
            if (!string.IsNullOrEmpty(profils) && CheminLocal.IsMatch(profils)) l.Add(Normaliser(profils));
            return l;
        }

        /// <summary>
        /// Domain controller: Active Directory database, logs and SYSVOL, read from the registry (they may live outside
        /// the Windows folder). Empty on a member server.
        /// </summary>
        public static List<string> InterditsAD()
        {
            var l = new List<string>();
            const string ntds = @"SYSTEM\CurrentControlSet\Services\NTDS\Parameters";
            Ajouter(l, LireRegistre(ntds, "DSA Working Directory"));
            var base_ = LireRegistre(ntds, "DSA Database file");
            if (!string.IsNullOrEmpty(base_)) { try { Ajouter(l, Path.GetDirectoryName(base_)); } catch { } }
            Ajouter(l, LireRegistre(ntds, "Database log files path"));
            var sysvol = LireRegistre(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "SysVol");
            if (!string.IsNullOrEmpty(sysvol))
            {
                // Value like C:\Windows\SYSVOL\sysvol: go up to the SYSVOL folder (staging, domain and sysvol).
                string dossier = null;
                try
                {
                    for (var d = new DirectoryInfo(sysvol); d != null; d = d.Parent)
                        if (string.Equals(d.Name, "SYSVOL", StringComparison.OrdinalIgnoreCase)) dossier = d.FullName;
                }
                catch { }
                Ajouter(l, dossier ?? sysvol);
            }
            return l;
        }

        private static void Ajouter(List<string> l, string chemin)
        {
            if (string.IsNullOrEmpty(chemin) || !CheminLocal.IsMatch(chemin)) return;
            var n = Normaliser(chemin);
            if (n.Length > 3) l.Add(n); // never a whole volume
        }

        private static string LireRegistre(string cle, string valeur)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(cle, false))
                    return k == null ? null : k.GetValue(valeur) as string;
            }
            catch { return null; }
        }

        public static bool SousUn(string chemin, List<string> liste)
        {
            foreach (var i in liste) if (Sous(chemin, i)) return true;
            return false;
        }

        private static readonly Regex AppData = new Regex(@"^[A-Za-z]:\\Users\\[^\\]+\\AppData(\\|$)", RegexOptions.IgnoreCase);

        public static bool EstAppData(string chemin) { return AppData.IsMatch(chemin); }

        public static bool Interdit(string chemin, List<string> interdits)
        {
            foreach (var i in interdits) if (Sous(chemin, i)) return true;
            if (AppData.IsMatch(chemin)) return true;
            if (chemin.IndexOf("\\System Volume Information", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        /// <summary>Canonical local path on a fixed volume of this server, without ".." or special prefix.</summary>
        public static bool Valide(string chemin)
        {
            if (string.IsNullOrEmpty(chemin) || chemin.Length > 1000 || !CheminLocal.IsMatch(chemin)) return false;
            foreach (var morceau in chemin.Split('\\')) if (morceau == "." || morceau == ".." || morceau.EndsWith(".") || morceau.EndsWith(" ")) return false;
            string complet;
            try { complet = Path.GetFullPath(chemin); } catch { return false; }
            if (!string.Equals(Normaliser(complet), Normaliser(chemin), StringComparison.OrdinalIgnoreCase)) return false;
            try { return new DriveInfo(chemin.Substring(0, 1)).DriveType == DriveType.Fixed; } catch { return false; }
        }

        /// <summary>
        /// Roots to scan. Automatic mode: disk shares of the server (except special shares and exclusions).
        /// Otherwise: configured paths (UNC to this server or local path). A share inside another one is scanned once.
        /// Exclusions (share names or paths) are returned as local paths in "exclus".
        /// </summary>
        public static List<Racine> Racines(bool auto, string[] chemins, string[] exclusions, string machine, List<Partage> partages, List<string> exclus, List<string> messages)
        {
            var interdits = Interdits();
            var interditsAD = InterditsAD();
            var parNom = new Dictionary<string, Partage>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in partages) parNom[p.Nom] = p;

            Func<string, string> local = c =>
            {
                var m = Regex.Match(c ?? "", @"^\\\\([^\\]+)\\([^\\]+)(\\.*)?$");
                if (m.Success)
                {
                    if (!string.Equals(m.Groups[1].Value.Split('.')[0], machine, StringComparison.OrdinalIgnoreCase)) return null;
                    Partage p;
                    if (!parNom.TryGetValue(m.Groups[2].Value, out p)) return null;
                    return Normaliser(p.Chemin.TrimEnd('\\') + m.Groups[3].Value);
                }
                return Normaliser(c ?? "");
            };

            foreach (var x in exclusions ?? new string[0])
            {
                if (string.IsNullOrEmpty(x)) continue;
                Partage p;
                if (parNom.TryGetValue(x, out p)) { if (Valide(Normaliser(p.Chemin))) exclus.Add(Normaliser(p.Chemin)); continue; }
                var l = local(x);
                if (l != null && Valide(l)) exclus.Add(l);
            }

            var candidats = new List<Racine>();
            if (auto)
            {
                foreach (var p in partages)
                {
                    if (Speciaux.Contains(p.Nom) || Lecteur.IsMatch(p.Nom)) continue;
                    var c = Normaliser(p.Chemin);
                    if (!Valide(c)) { messages.Add("Share skipped (path not local or not canonical): \"" + p.Nom + "\""); continue; }
                    if (SousUn(c, interditsAD)) { messages.Add("Share skipped (Active Directory database): \"" + p.Nom + "\""); continue; }
                    if (Interdit(c, interdits)) { messages.Add("Share skipped (system location): \"" + p.Nom + "\""); continue; }
                    candidats.Add(new Racine { Chemin = c, Partage = p.Nom });
                }
            }
            else
            {
                foreach (var brut in chemins ?? new string[0])
                {
                    var c = local(brut);
                    if (c == null || !Valide(c)) { messages.Add("Path refused (UNC of another server, unknown share or non-canonical path): \"" + brut + "\""); continue; }
                    if (SousUn(c, interditsAD)) { messages.Add("Path refused (Active Directory database): \"" + brut + "\""); continue; }
                    if (Interdit(c, interdits)) { messages.Add("Path refused (system location): \"" + brut + "\""); continue; }
                    var m = Regex.Match(brut, @"^\\\\[^\\]+\\([^\\]+)");
                    candidats.Add(new Racine { Chemin = c, Partage = m.Success ? m.Groups[1].Value : c });
                }
            }

            // Exclusions and duplicates: a folder already covered by another root is scanned once.
            candidats.Sort((a, b) => a.Chemin.Length.CompareTo(b.Chemin.Length));
            var retenues = new List<Racine>();
            foreach (var r in candidats)
            {
                var couvert = false;
                foreach (var e in exclus) if (Sous(r.Chemin, e)) couvert = true;
                foreach (var d in retenues) if (Sous(r.Chemin, d.Chemin)) couvert = true;
                if (!couvert && retenues.Count < 200) retenues.Add(r);
            }
            exclus.AddRange(interdits);
            exclus.AddRange(interditsAD);
            return retenues;
        }
    }

    public static class Scan
    {
        private const uint READ_CONTROL = 0x20000, FILE_LIST_DIRECTORY = 0x1, SYNCHRONIZE = 0x100000;
        private const uint FILE_SHARE_ALL = 0x7, OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        // FILE_ID_BOTH_DIR_INFO (classes 10/11): available since Windows Vista / Server 2008. The FILE_FULL_DIR_INFO classes (14/15)
        // used before 1.2.1 only exist since Windows 8 / Server 2012 and fail on Windows Server 2008 R2.
        private const int FileIdBothDirectoryInfo = 10, FileIdBothDirectoryRestartInfo = 11;
        private const int DecalageNom = 104; // offset of FileName in FILE_ID_BOTH_DIR_INFO (after ShortName and the 8-byte aligned FileId)
        private const int ERROR_NO_MORE_FILES = 18;
        private const int MaxDossiers = 50000, MaxAces = 150000;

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

        /// <summary>Enables SeBackupPrivilege in the process token (the account must hold it).</summary>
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
                if (erreur != 0) throw new InvalidOperationException("Backup privilege not held by this account (error " + erreur + "): check the \"Back up files and directories\" right (local policy or GPO).");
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
                var classe = FileIdBothDirectoryRestartInfo;
                while (true)
                {
                    if (!GetFileInformationByHandleEx(h, classe, tampon, taille))
                    {
                        var e = Marshal.GetLastWin32Error();
                        if (e == ERROR_NO_MORE_FILES) break;
                        throw new Win32Exception(e);
                    }
                    classe = FileIdBothDirectoryInfo;
                    var decalage = 0;
                    while (true)
                    {
                        var entree = IntPtr.Add(tampon, decalage);
                        var suivant = Marshal.ReadInt32(entree, 0);
                        var attributs = (uint)Marshal.ReadInt32(entree, 56);
                        var longueur = Marshal.ReadInt32(entree, 60);
                        var nom = Marshal.PtrToStringUni(IntPtr.Add(entree, DecalageNom), longueur / 2);
                        if ((attributs & 0x10) != 0 && (attributs & 0x400) == 0 && nom != "." && nom != "..") noms.Add(nom);
                        if (suivant == 0) break;
                        decalage += suivant;
                    }
                }
            }
            finally { Marshal.FreeHGlobal(tampon); }
            return noms;
        }

        private sealed class InfoSid { public string Nom; public bool Systeme; public bool Large; public List<string> Motifs; }

        // Groups that include (almost) everyone: an explicit write right for them is an anomaly.
        private static readonly HashSet<string> LargesConnus = new HashSet<string> { "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-7", "S-1-5-32-546", "S-1-5-2" };
        private static bool EstLarge(string sid)
        {
            if (LargesConnus.Contains(sid)) return true;
            // Domain Users (513), Domain Guests (514), Domain Computers (515).
            return sid.StartsWith("S-1-5-21-") && (sid.EndsWith("-513") || sid.EndsWith("-514") || sid.EndsWith("-515"));
        }

        private const int Controle = 0x40000 | 0x80000 | 0x10000000; // change permissions, take ownership, GENERIC_ALL
        private const int Ecriture = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000000; // write, append, delete, GENERIC_WRITE

        private sealed class Element
        {
            public string Chemin;
            public HashSet<string> Parent;
        }

        /// <summary>
        /// Walks the roots and returns the JSON (v2) to send: folders with explicit rights (new compared with the parent)
        /// or broken inheritance, with their entries; reasons are codes, translated by the platform.
        /// </summary>
        public static string Executer(List<Racine> racines, List<string> exclus, string[] conformes, string machine, List<string> messages)
        {
            ActiverSauvegarde();
            var cache = new Dictionary<string, InfoSid>();
            var ignores = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "$RECYCLE.BIN", "System Volume Information" };
            var exclusSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var e in exclus) exclusSet.Add(e.TrimEnd('\\'));
            var conf = new HashSet<string>(conformes ?? new string[0], StringComparer.OrdinalIgnoreCase);
            var dossiers = 0; var conformesNb = 0; var anomaliesNb = 0; var erreurs = 0; var nbItems = 0; var nbAces = 0;
            var parPartage = new int[racines.Count];
            var items = new StringBuilder();

            for (var ir = 0; ir < racines.Count; ir++)
            {
                var pile = new Stack<Element>();
                var depart = racines[ir].Chemin;
                pile.Push(new Element { Chemin = depart.Length == 3 ? depart : depart.TrimEnd('\\'), Parent = null });
                while (pile.Count > 0)
                {
                    var courant = pile.Pop();
                    var chemin = courant.Chemin;
                    if (courant.Parent != null && (exclusSet.Contains(chemin.TrimEnd('\\')) || Partages.EstAppData(chemin))) continue;
                    var miennes = new HashSet<string>();
                    try
                    {
                        using (var h = Ouvrir(chemin))
                        {
                            var sd = Descripteur(h);
                            dossiers++; parPartage[ir]++;
                            var coupe = (sd.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0;
                            var aces = new StringBuilder(); var nb = 0;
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
                                    if (courant.Parent != null && courant.Parent.Contains(signature)) continue;
                                    var info = Resoudre(ca.SecurityIdentifier, cache, conf);
                                    if (info.Systeme) continue;
                                    var motifs = new List<string>(info.Motifs);
                                    if (info.Large && type == "Allow")
                                    {
                                        if ((ca.AccessMask & Controle) != 0) motifs.Add("LARGE_CONTROLE");
                                        else if ((ca.AccessMask & Ecriture) != 0) motifs.Add("LARGE_ECRITURE");
                                    }
                                    if (motifs.Count == 0) conformesNb++; else anomaliesNb++;
                                    if (nbAces >= MaxAces) continue;
                                    if (nb > 0) aces.Append(',');
                                    aces.Append("{\"c\":").Append(Outils.Json(info.Nom)).Append(",\"d\":").Append(Outils.Json(droits))
                                        .Append(",\"t\":").Append(Outils.Json(type)).Append(",\"m\":[");
                                    for (var i = 0; i < motifs.Count; i++) { if (i > 0) aces.Append(','); aces.Append(Outils.Json(motifs[i])); }
                                    aces.Append("]}");
                                    nb++; nbAces++;
                                }
                            }
                            if ((nb > 0 || coupe) && nbItems < MaxDossiers)
                            {
                                if (nbItems > 0) items.Append(',');
                                items.Append("{\"o\":").Append(Outils.Json(chemin.Length > 1000 ? chemin.Substring(0, 1000) : chemin))
                                     .Append(",\"s\":").Append(ir).Append(",\"p\":").Append(coupe ? "true" : "false")
                                     .Append(",\"a\":[").Append(aces).Append("]}");
                                nbItems++;
                            }
                            foreach (var sous in SousDossiers(h))
                                if (!ignores.Contains(sous)) pile.Push(new Element { Chemin = Path.Combine(chemin, sous), Parent = miennes });
                        }
                    }
                    catch (Exception e)
                    {
                        erreurs++;
                        if (messages.Count < 40) messages.Add("Unreadable folder \"" + chemin + "\": \"" + e.Message + "\"");
                    }
                }
            }
            if (erreurs > 20) messages.Add(erreurs + " dossiers illisibles au total");
            if (nbItems >= MaxDossiers || nbAces >= MaxAces) messages.Add("Detail truncated: at most " + MaxDossiers + " folders or " + MaxAces + " entries");

            var json = new StringBuilder();
            json.Append("{\"v\":2,\"agent\":").Append(Outils.Json(Outils.Version)).Append(",\"machine\":").Append(Outils.Json(machine))
                .Append(",\"dossiers\":").Append(dossiers)
                .Append(",\"conformes\":").Append(conformesNb)
                .Append(",\"anomaliesTotal\":").Append(anomaliesNb)
                .Append(",\"erreurs\":").Append(erreurs)
                .Append(",\"messages\":[");
            for (var i = 0; i < messages.Count && i < 60; i++) { if (i > 0) json.Append(','); json.Append(Outils.Json(messages[i])); }
            json.Append("],\"partages\":[");
            for (var i = 0; i < racines.Count; i++)
            {
                if (i > 0) json.Append(',');
                json.Append("{\"n\":").Append(Outils.Json(racines[i].Partage)).Append(",\"p\":").Append(Outils.Json(racines[i].Chemin)).Append(",\"d\":").Append(parPartage[i]).Append('}');
            }
            json.Append("],\"items\":[").Append(items).Append("]}");
            return json.ToString();
        }

        private static InfoSid Resoudre(SecurityIdentifier sid, Dictionary<string, InfoSid> cache, HashSet<string> conformes)
        {
            InfoSid info;
            if (cache.TryGetValue(sid.Value, out info)) return info;
            info = new InfoSid { Nom = sid.Value, Motifs = new List<string>(), Large = EstLarge(sid.Value) };
            // Built-in accounts (SYSTEM, Administrators, CREATOR OWNER...) ignored, except very broad groups.
            info.Systeme = !sid.Value.StartsWith("S-1-5-21-") && !info.Large;
            if (!info.Systeme)
            {
                var bin = new byte[sid.BinaryLength];
                sid.GetBinaryForm(bin, 0);
                var n = new StringBuilder(512); var d = new StringBuilder(512); int cn = 512, cd = 512, usage;
                if (!LookupAccountSid(null, bin, n, ref cn, d, ref cd, out usage)) { if (!info.Large) info.Motifs.Add("ORPHELIN"); }
                else
                {
                    var dom = d.ToString();
                    info.Nom = dom.Length > 0 ? dom + "\\" + n : n.ToString();
                    if (sid.Value.StartsWith("S-1-5-21-"))
                    {
                        var type = usage == 1 ? "U" : (usage == 2 || usage == 4 || usage == 5) ? "G" : usage == 9 ? "O" : "I";
                        if (type == "U") info.Motifs.Add("UTILISATEUR");
                        else if (type == "O") info.Motifs.Add("ORDINATEUR");
                        else if (type == "I") info.Motifs.Add("INCONNU");
                        if (!conformes.Contains(dom) && !string.Equals(dom, Environment.MachineName, StringComparison.OrdinalIgnoreCase)) info.Motifs.Add("AUTRE_DOMAINE:" + dom);
                    }
                }
            }
            cache[sid.Value] = info;
            return info;
        }
    }
}
