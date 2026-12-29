using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Agents de scan NTFS installes sur les serveurs de fichiers : inscription par code a usage unique (4 heures),
/// cle HMAC propre a chaque serveur, reception des resultats signes. Les textes affiches sont construits ici
/// a partir de codes : l'agent ne peut pas injecter de message libre dans les raisons.
/// </summary>
public sealed class AgentsNtfs
{
    public static readonly TimeSpan ValiditeCode = TimeSpan.FromHours(4);
    private const int EchecsMax = 10;
    private static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(15);

    private readonly BaseDonnees _db;
    private readonly ProtecteurSecrets _secrets;
    private readonly Journal _journal;
    private readonly object _verrou = new();

    public AgentsNtfs(BaseDonnees db, ProtecteurSecrets secrets, Journal journal) { _db = db; _secrets = secrets; _journal = journal; }

    private static string Sha(string v) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(v)));

    /// <summary>Nouveau code d'inscription (remplace le precedent). Renvoie le code en clair, affiche une seule fois.</summary>
    public string NouveauCode(ServeurFichiers s)
    {
        var code = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        lock (_verrou)
        {
            var x = _db.Serveurs.FindById(s.Id) ?? throw new InvalidOperationException("Serveur inconnu.");
            x.InscriptionCodeHache = Sha(code);
            x.InscriptionExpire = DateTime.UtcNow + ValiditeCode;
            x.InscriptionEchecs = 0;
            _db.Serveurs.Update(x);
            s.InscriptionExpire = x.InscriptionExpire;
        }
        return code;
    }

    public sealed record Refus(int Statut, string Message);

    public (string? Cle, Refus? Refus) Inscrire(string? id, string? code, string? machine)
    {
        lock (_verrou)
        {
            if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } s) return (null, new Refus(404, "Unknown server: it was deleted from VigieAD, generate a new script."));
            if (s.InscriptionCodeHache is null || s.InscriptionExpire is null || s.InscriptionExpire < DateTime.UtcNow)
                return (null, new Refus(403, "No valid enrollment code (expired, already used or too many attempts): generate a new script from VigieAD."));
            var ok = code is not null && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Sha(code)), Encoding.ASCII.GetBytes(s.InscriptionCodeHache));
            if (!ok)
            {
                if (++s.InscriptionEchecs >= EchecsMax) { s.InscriptionCodeHache = null; s.InscriptionExpire = null; }
                _db.Serveurs.Update(s);
                _journal.Ecrire("Inscription d'agent refusée", $"{s.Nom} : code incorrect", "Agent");
                return (null, new Refus(403, "Incorrect enrollment code: generate a new script from VigieAD."));
            }
            var court = s.Nom.Split('.')[0];
            if (machine is null || !machine.Equals(court, StringComparison.OrdinalIgnoreCase))
                return (null, new Refus(403, $"This code is reserved for server {s.Nom}: run the script on that server."));
            var cle = RandomNumberGenerator.GetBytes(32);
            s.AgentCleProtegee = _secrets.Proteger(Convert.ToBase64String(cle));
            s.AgentInscritLe = DateTime.UtcNow;
            s.AgentMachine = machine.ToUpperInvariant();
            s.AgentDernierHorodatage = 0;
            s.AgentNonces = new();
            // Chaine vide = agent v2 inscrit, en attente de son premier sondage (null = agent v1).
            s.AgentVersion = "";
            s.AgentDernierContact = null;
            // Premier scan des le premier sondage de l'agent.
            s.ScanEtat = EtatsScan.Demande; s.ScanDemandeLe = DateTime.UtcNow; s.ScanDemandePar = "installation"; s.ScanMessage = "";
            s.InscriptionCodeHache = null;
            s.InscriptionExpire = null;
            s.InscriptionEchecs = 0;
            _db.Serveurs.Update(s);
            _journal.Ecrire("Agent inscrit", $"{s.Nom} ({s.AgentMachine})", "Agent");
            return (Convert.ToBase64String(cle), null);
        }
    }

    public void Revoquer(ServeurFichiers s)
    {
        lock (_verrou)
        {
            var x = _db.Serveurs.FindById(s.Id);
            if (x is null) return;
            x.AgentCleProtegee = null; x.AgentInscritLe = null; x.AgentMachine = null; x.AgentDerniereRemontee = null;
            x.AgentVersion = null; x.AgentDernierContact = null; x.AgentNonces = new();
            if (x.ScanEtat is EtatsScan.Demande or EtatsScan.EnCours) { x.ScanEtat = ""; x.ScanMessage = ""; }
            x.InscriptionCodeHache = null; x.InscriptionExpire = null;
            _db.Serveurs.Update(x);
        }
    }

    // ------------------------------------------------------------------ Authentification des requetes

    /// <summary>Reponse unique aux echecs d'authentification : ne revele pas si l'agent existe, est revoque ou a mal signe.</summary>
    /// <summary>
    /// Messages de l'agent 1.2+ (en anglais) ramenes a la forme francaise de reference, que l'interface traduit selon la langue
    /// de chacun. Un message inconnu (erreur HTTP detaillee, exception Windows) est garde tel quel.
    /// </summary>
    private static readonly (Regex Motif, string Francais)[] MessagesAgent =
    {
        (new(@"^Share skipped \(path not local or not canonical\): ""(.*)""$"), "Partage ignoré (chemin non local ou non canonique) : « $1 »"),
        (new(@"^Share skipped \(system location\): ""(.*)""$"), "Partage ignoré (emplacement système) : « $1 »"),
        (new(@"^Path refused \(UNC of another server, unknown share or non-canonical path\): ""(.*)""$"), "Chemin refusé (UNC d'un autre serveur, partage inconnu ou chemin non canonique) : « $1 »"),
        (new(@"^Path refused \(system location\): ""(.*)""$"), "Chemin refusé (emplacement système) : « $1 »"),
        (new(@"^Path refused \(Active Directory database\): ""(.*)""$"), "Chemin refusé (base Active Directory) : « $1 »"),
        (new(@"^Share skipped \(Active Directory database\): ""(.*)""$"), "Partage ignoré (base Active Directory) : « $1 »"),
        (new(@"^Unreadable folder ""(.*)"": ""(.*)""$"), "Dossier illisible « $1 » : « $2 »"),
        (new(@"^Detail truncated: at most (\d+) folders or (\d+) entries$"), "Détail tronqué : $1 dossiers ou $2 entrées au plus"),
        (new(@"^Backup privilege not held by this account \(error (\d+)\): .*$"), "Privilège de sauvegarde non détenu par ce compte (erreur $1) : vérifiez le droit « Sauvegarder des fichiers et des répertoires » (stratégie locale ou GPO)."),
        (new(@"^No folder to scan: .*$"), "Aucun dossier à analyser : vérifiez la configuration (chemins ou partages) dans la plateforme."),
        (new(@"^Configuration refused: (.*)$"), "Configuration refusée par l'agent : « $1 »"),
    };

    public static string MessageAgent(string? m)
    {
        if (string.IsNullOrEmpty(m)) return m ?? "";
        foreach (var (motif, fr) in MessagesAgent) if (motif.IsMatch(m)) return motif.Replace(m, fr);
        return m;
    }

    public static readonly Refus NonAutorise = new(401, "Not authorized: agent revoked or reinstalled elsewhere, or clock difference over 5 minutes.");
    private const int MaxNonces = 400;

    private static long? Horodatage(string? h)
    {
        if (!long.TryParse(h, out var ts)) return null;
        var moment = DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(ts, 0, 4102444800)).UtcDateTime;
        return (DateTime.UtcNow - moment).Duration() > Tolerance ? null : ts;
    }

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
    private static string Hmac(byte[] cle, string texte) => Hex(HMACSHA256.HashData(cle, Encoding.UTF8.GetBytes(texte)));
    private static bool Egal(string attendu, string? recu) => recu is not null
        && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(attendu), Encoding.ASCII.GetBytes(recu.ToLowerInvariant()));

    public sealed record Requete(string? Serveur, string? Horodatage, string? Nonce, string? Signature);

    /// <summary>Controle sans le corps (avant de lire jusqu'a 30 Mo) : agent inscrit, horodatage frais, nonce bien forme et pas deja vu.</summary>
    public Refus? PreControler(Requete q)
    {
        if (Ids.Lire(q.Serveur) is not { } oid || _db.Serveurs.FindById(oid) is not { } x || x.AgentCleProtegee is null) return NonAutorise;
        if (Horodatage(q.Horodatage) is not { } ts) return NonAutorise;
        // Agent v1 : seulement tant qu'aucun agent v2 n'est inscrit (pas de retour au protocole faible).
        if (q.Nonce is null) return x.AgentVersion is not null || ts <= x.AgentDernierHorodatage ? NonAutorise : null;
        if (q.Nonce.Length != 32 || !q.Nonce.All(Uri.IsHexDigit)) return NonAutorise;
        return x.AgentNonces.Contains($"{ts}:{q.Nonce.ToLowerInvariant()}") ? NonAutorise : null;
    }

    /// <summary>
    /// Verifie la signature et consomme le nonce. v2 : HMAC(cle, v2|POST|chemin|idServeur|horodatage|nonce|sha256(corps)), nonce memorise
    /// 15 minutes (persiste). v1 (sans nonce, /resultat uniquement) : HMAC(cle, horodatage\nsha256(corps)), horodatage strictement croissant.
    /// </summary>
    private (ServeurFichiers? Serveur, byte[]? Cle, Refus? Refus) Authentifier(Requete q, string chemin, byte[] corps)
    {
        if (Ids.Lire(q.Serveur) is not { } oid || _db.Serveurs.FindById(oid) is not { } x || x.AgentCleProtegee is null) return (null, null, NonAutorise);
        if (Horodatage(q.Horodatage) is not { } ts) return (null, null, NonAutorise);
        var cle = Convert.FromBase64String(_secrets.Lire(x.AgentCleProtegee) ?? "");
        var empreinte = Hex(SHA256.HashData(corps));
        if (q.Nonce is null)
        {
            if (chemin != "/api/agent/resultat" || x.AgentVersion is not null || ts <= x.AgentDernierHorodatage) return (null, null, NonAutorise);
            if (!Egal(Hmac(cle, q.Horodatage + "\n" + empreinte), q.Signature)) { _journal.Ecrire("Envoi d'agent refusé", $"{x.Nom} : signature invalide", "Agent"); return (null, null, NonAutorise); }
            x.AgentDernierHorodatage = ts;
            _db.Serveurs.Update(x);
            return (x, cle, null);
        }
        var nonce = q.Nonce.ToLowerInvariant();
        if (nonce.Length != 32 || !nonce.All(Uri.IsHexDigit)) return (null, null, NonAutorise);
        if (!Egal(Hmac(cle, $"v2|POST|{chemin}|{x.Id}|{q.Horodatage}|{nonce}|{empreinte}"), q.Signature))
        {
            _journal.Ecrire("Requête d'agent refusée", $"{x.Nom} : signature invalide", "Agent");
            return (null, null, NonAutorise);
        }
        var limite = DateTimeOffset.UtcNow.Add(-Tolerance - Tolerance).ToUnixTimeSeconds();
        x.AgentNonces = x.AgentNonces.Where(n => long.TryParse(n.Split(':')[0], out var t) && t >= limite).ToList();
        var marque = $"{ts}:{nonce}";
        if (x.AgentNonces.Contains(marque)) return (null, null, NonAutorise);
        x.AgentNonces.Add(marque);
        if (x.AgentNonces.Count > MaxNonces) x.AgentNonces = x.AgentNonces.TakeLast(MaxNonces).ToList();
        _db.Serveurs.Update(x);
        return (x, cle, null);
    }

    /// <summary>Signature de la reponse : HMAC(cle, rep|nonce|horodatage|sha256(reponse)). L'agent rejette toute reponse non signee.</summary>
    public static string SignerReponse(byte[] cle, Requete q, string reponse)
        => Hmac(cle, $"rep|{q.Nonce!.ToLowerInvariant()}|{q.Horodatage}|{Hex(SHA256.HashData(Encoding.UTF8.GetBytes(reponse)))}");

    // ------------------------------------------------------------------ Actualisation a la demande et scan quotidien

    public static readonly TimeSpan DelaiPriseEnCharge = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan DureeMaxScan = TimeSpan.FromHours(9) + TimeSpan.FromMinutes(15);
    public static readonly TimeSpan EcartDemandes = TimeSpan.FromMinutes(30);

    /// <summary>Heure locale du scan quotidien : celle du serveur, sinon une heure avant l'audit AD.</summary>
    public static TimeSpan HeureScan(ServeurFichiers s, Parametres p)
    {
        if (TimeSpan.TryParse(s.HeureScan, out var h) && h >= TimeSpan.Zero && h < TimeSpan.FromDays(1)) return h;
        var heure = TimeSpan.TryParse(p.HeureAudit, out var a) ? a - TimeSpan.FromHours(1) : TimeSpan.FromHours(1);
        return heure < TimeSpan.Zero ? heure + TimeSpan.FromDays(1) : heure;
    }

    /// <summary>Applique les delais : demande non prise en charge, scan sans resultat. Renvoie vrai si l'etat a change.</summary>
    public static bool Echeances(ServeurFichiers s)
    {
        var maintenant = DateTime.UtcNow;
        if (s.ScanEtat == EtatsScan.Demande && s.ScanDemandeLe is { } d && maintenant - d > DelaiPriseEnCharge)
        {
            s.ScanEtat = EtatsScan.Echec; s.ScanFinLe = maintenant;
            s.ScanMessage = "Demande non prise en charge en 30 minutes : l'agent ne contacte plus la plateforme (serveur arrêté, pare-feu, agent à réinstaller ?).";
            return true;
        }
        if (s.ScanEtat == EtatsScan.EnCours && s.ScanDebutLe is { } e && maintenant - e > DureeMaxScan)
        {
            s.ScanEtat = EtatsScan.Echec; s.ScanFinLe = maintenant;
            s.ScanMessage = "Scan sans résultat après 9 heures : interrompu ou trop long.";
            return true;
        }
        return false;
    }

    public sealed record Demande(bool Acceptee, string Message);

    /// <summary>Demande d'actualisation par un utilisateur : jamais deux scans a la fois, au plus une demande toutes les 30 minutes.</summary>
    public Demande Demander(ServeurFichiers serveur, string auteur)
    {
        lock (_verrou)
        {
            var s = _db.Serveurs.FindById(serveur.Id);
            if (s is null || !s.AgentActif) return new(false, "Aucun agent installé sur ce serveur.");
            if (s.AgentVersion is null) return new(false, "Agent v1 : réinstallez l'agent pour activer l'actualisation à la demande.");
            Echeances(s);
            if (s.ScanEtat is EtatsScan.Demande or EtatsScan.EnCours) return new(false, "Une actualisation est déjà en cours.");
            if (s.ScanDebutLe is { } debut && DateTime.UtcNow - debut < EcartDemandes)
                return new(false, $"Un scan a eu lieu il y a moins de 30 minutes : nouvelle actualisation possible à {(debut + EcartDemandes).ToLocalTime():HH:mm}.");
            s.ScanEtat = EtatsScan.Demande; s.ScanDemandeLe = DateTime.UtcNow; s.ScanDemandePar = auteur; s.ScanMessage = "";
            _db.Serveurs.Update(s);
            return new(true, "Actualisation demandée : l'agent la prend en charge en moins de 5 minutes.");
        }
    }

    private sealed class Sondage { public int v { get; set; } public string? agent { get; set; } public string? etat { get; set; } public string? message { get; set; } }

    /// <summary>
    /// Sondage de l'agent (toutes les 5 minutes). Reponse : ordre de scan et configuration simple (mode partages, chemins,
    /// exclusions, domaines conformes). Jamais de code, de commande, d'adresse, de cle ni d'horaire de tache.
    /// </summary>
    public (string? Reponse, string? Signature, Refus? Refus) Consigne(Requete q, byte[] corps)
    {
        Sondage? e;
        try { e = JsonSerializer.Deserialize<Sondage>(corps, new JsonSerializerOptions { MaxDepth = 4 }); }
        catch (JsonException) { e = null; }
        lock (_verrou)
        {
            var (s, cle, refus) = Authentifier(q, "/api/agent/consigne", corps);
            if (refus is not null || s is null || cle is null) return (null, null, refus ?? NonAutorise);
            if (e is null || e.v != 2) return (null, null, new Refus(400, "Unreadable content."));
            var maintenant = DateTime.UtcNow;
            s.AgentDernierContact = maintenant;
            s.AgentVersion = Borne(e.agent, 20) is { Length: > 0 } v && v.All(c => char.IsDigit(c) || c == '.') ? v : "?";
            Echeances(s);
            var etat = e.etat ?? "";
            if (etat is "echec" or "refus")
            {
                if (s.ScanEtat == EtatsScan.EnCours)
                {
                    s.ScanEtat = EtatsScan.Echec; s.ScanFinLe = maintenant;
                    s.ScanMessage = etat == "refus" ? "Scan à la demande refusé par l'agent : un scan a déjà eu lieu il y a moins de 30 minutes." : "Échec signalé par l'agent : " + MessageAgent(Borne(e.message, 1200));
                    _journal.Ecrire("Scan NTFS en échec", $"{s.Nom} : {s.ScanMessage}", "Agent");
                }
                _db.Serveurs.Update(s);
                return Repondre(s, cle, q, null);
            }
            // Un sondage pendant un scan signifie que le scan s'est arrete sans resultat (la tache n'execute qu'une instance a la fois).
            if (s.ScanEtat == EtatsScan.EnCours)
            {
                s.ScanEtat = EtatsScan.Echec; s.ScanFinLe = maintenant;
                s.ScanMessage = "Scan interrompu ou résultat non reçu par la plateforme.";
            }
            string? motif = null;
            var creneau = DateTime.Today + HeureScan(s, _db.LireParametres());
            var creneauDu = DateTime.Now >= creneau && (s.ScanQuotidienLe is null || s.ScanQuotidienLe < creneau);
            if (s.ScanEtat == EtatsScan.Demande) motif = "demande";
            else if (s.Actif && creneauDu) motif = "quotidien";
            // Un scan lance apres le creneau du jour tient lieu de scan quotidien (pas de second scan dans la foulee).
            if (motif is not null && creneauDu) s.ScanQuotidienLe = creneau;
            if (motif is not null) { s.ScanEtat = EtatsScan.EnCours; s.ScanDebutLe = maintenant; s.ScanMessage = ""; }
            _db.Serveurs.Update(s);
            return Repondre(s, cle, q, motif);
        }
    }

    private (string?, string?, Refus?) Repondre(ServeurFichiers s, byte[] cle, Requete q, string? motif)
    {
        var json = JsonSerializer.Serialize(new
        {
            scan = motif is not null,
            motif = motif ?? "",
            partagesAuto = s.PartagesAuto,
            racines = s.PartagesAuto ? new List<string>() : s.Chemins.Take(50).ToList(),
            exclusions = s.Exclusions.Take(50).ToList(),
            conformes = Conformes(s).Take(50).ToList(),
        });
        return (json, SignerReponse(cle, q, json), null);
    }

    /// <summary>Domaines dont les comptes sont conformes sur ce serveur (DNS, nom court et NetBIOS).</summary>
    private List<string> Conformes(ServeurFichiers s)
    {
        var domaines = _db.Domaines.FindAll().ToList();
        var conformes = new List<string>();
        void Ajouter(string dom)
        {
            if (string.IsNullOrWhiteSpace(dom)) return;
            conformes.Add(dom); conformes.Add(dom.Split('.')[0]);
            var nb = domaines.FirstOrDefault(d => d.Nom.Equals(dom, StringComparison.OrdinalIgnoreCase))?.NomNetBIOS;
            if (!string.IsNullOrEmpty(nb)) conformes.Add(nb);
        }
        Ajouter(s.DomaineConforme);
        foreach (var t in s.DomainesToleres) Ajouter(t);
        return conformes.Distinct(StringComparer.OrdinalIgnoreCase).Where(c => Valider.Hote(c)).ToList();
    }

    // ------------------------------------------------------------------ Reception des resultats

    private sealed class Envoi
    {
        public int v { get; set; }
        public string? machine { get; set; }
        public int dossiers { get; set; }
        public int conformes { get; set; }
        public int anomaliesTotal { get; set; }
        public int erreurs { get; set; }
        public List<string>? messages { get; set; }
        public List<Ligne>? anomalies { get; set; }
        public List<PartageEnvoi>? partages { get; set; }
        public List<Item>? items { get; set; }
    }

    private sealed class Ligne
    {
        public string? o { get; set; }
        public string? c { get; set; }
        public string? d { get; set; }
        public string? t { get; set; }
        public List<string>? m { get; set; }
    }

    private sealed class PartageEnvoi { public string? n { get; set; } public string? p { get; set; } public int d { get; set; } }
    private sealed class Item { public string? o { get; set; } public int s { get; set; } public bool p { get; set; } public List<Ligne>? a { get; set; } }

    private static string Borne(string? v, int max) => v is null ? "" : v.Length <= max ? v : v[..max];

    /// <summary>Taille maximale d'un resultat une fois decompresse (agent 1.1.3+ : envoi gzip, signature sur les octets compresses).</summary>
    public const int MaxDecompresse = 64 * 1024 * 1024;

    public (string? Reponse, string? Signature, Refus? Refus) Recevoir(Requete q, byte[] corps, bool gzip = false)
    {
        ServeurFichiers s;
        byte[] cle;
        lock (_verrou)
        {
            var (x, k, refus) = Authentifier(q, "/api/agent/resultat", corps);
            if (refus is not null || x is null || k is null) return (null, null, refus ?? NonAutorise);
            x.AgentDerniereRemontee = DateTime.UtcNow;
            _db.Serveurs.Update(x);
            s = x; cle = k;
        }

        // Decompression APRES verification de la signature (seul un agent inscrit peut la declencher), bornee contre les bombes gzip.
        if (gzip)
        {
            try
            {
                using var z = new System.IO.Compression.GZipStream(new MemoryStream(corps), System.IO.Compression.CompressionMode.Decompress);
                using var sortie = new MemoryStream();
                var tampon = new byte[81920];
                int n;
                while ((n = z.Read(tampon, 0, tampon.Length)) > 0)
                {
                    if (sortie.Length + n > MaxDecompresse) return (null, null, new Refus(413, $"Result too large once decompressed (over {MaxDecompresse / 1048576} MB): reduce the scanned folders."));
                    sortie.Write(tampon, 0, n);
                }
                corps = sortie.ToArray();
            }
            catch (InvalidDataException) { return (null, null, new Refus(400, "Unreadable compressed content.")); }
        }

        Envoi? e;
        try { e = JsonSerializer.Deserialize<Envoi>(corps, new JsonSerializerOptions { MaxDepth = 8 }); }
        catch (JsonException) { return (null, null, new Refus(400, "Unreadable content.")); }
        if (e is null || (e.v != 1 && e.v != 2) || (e.v == 1) != (q.Nonce is null)) return (null, null, new Refus(400, "Unknown content version."));

        var r = new ResultatNtfs { Dossiers = Math.Max(0, e.dossiers), Erreurs = Math.Max(0, e.erreurs), Conformes = Math.Max(0, e.conformes), AnomaliesTotal = Math.Max(0, e.anomaliesTotal) };
        foreach (var m in (e.messages ?? new()).Take(60)) r.Messages.Add(MessageAgent(Borne(m, 500)));
        ResultatNtfs.Ace Ace(Ligne l) => new(Borne(l.c, 200), Borne(l.d, 200), l.t == "Deny" ? "Deny" : "Allow", (l.m ?? new()).Take(5).Select(x => Borne(x, 100)).ToList());
        if (e.v == 1)
        {
            // Agent v1 : seules les anomalies sont transmises, sans partage.
            r.Partages.Add(new ResultatNtfs.Partage("(agent v1)", "", r.Dossiers));
            foreach (var g in (e.anomalies ?? new()).Take(EnregistrementNtfs.MaxAnomaliesDetail).GroupBy(l => Borne(l.o, 1000)))
                r.Elements.Add(new ResultatNtfs.Element(g.Key, 0, false, g.Select(Ace).ToList()));
        }
        else
        {
            foreach (var p in (e.partages ?? new()).Take(200)) r.Partages.Add(new ResultatNtfs.Partage(Borne(p.n, 200), Borne(p.p, 1000), Math.Max(0, p.d)));
            foreach (var i in (e.items ?? new()).Take(EnregistrementNtfs.MaxDossiers))
                r.Elements.Add(new ResultatNtfs.Element(Borne(i.o, 1000), i.s, i.p, (i.a ?? new()).Take(200).Select(Ace).ToList()));
        }

        var declenchement = s.ScanEtat == EtatsScan.EnCours && s.ScanDemandeLe is { } dem && s.ScanDebutLe is { } deb && dem <= deb && deb - dem < DelaiPriseEnCharge
            ? "Actualisation" : "Agent";
        var mesure = EnregistrementNtfs.Enregistrer(_db, s, r, declenchement);

        var resume = $"« {s.Nom} » (agent) : {mesure.Anomalies} anomalie(s) sur {mesure.Total} permissions explicites, {r.Dossiers} dossiers analysés.";
        var ex = new Execution { Debut = s.ScanDebutLe ?? DateTime.UtcNow, Fin = DateTime.UtcNow, Declenchement = declenchement, Statut = r.Erreurs > 0 ? "Terminé avec erreurs" : "Terminé" };
        ex.Messages.Add(resume);
        foreach (var m in r.Messages.Take(21)) ex.Messages.Add(m);
        _db.Executions.Insert(ex);

        lock (_verrou)
        {
            if (_db.Serveurs.FindById(s.Id) is { } x)
            {
                x.ScanEtat = EtatsScan.Termine; x.ScanFinLe = DateTime.UtcNow;
                x.ScanMessage = $"{mesure.Anomalies} anomalie(s), {r.Dossiers} dossiers analysés" + (r.Erreurs > 0 ? $", {r.Erreurs} illisible(s)" : "") + ".";
                if (x.ScanDebutLe is null) x.ScanDebutLe = ex.Debut;
                _db.Serveurs.Update(x);
            }
        }
        const string ok = "Results received.";
        return (ok, q.Nonce is null ? null : SignerReponse(cle, q, ok), null);
    }

    // ------------------------------------------------------------------ Script d'installation

    private static string Ressource(string nom)
    {
        using var flux = typeof(AgentsNtfs).Assembly.GetManifestResourceStream("Agent." + nom) ?? throw new InvalidOperationException("Ressource absente : " + nom);
        using var lecteur = new StreamReader(flux, Encoding.UTF8);
        return lecteur.ReadToEnd().Replace("\r\n", "\n");
    }


    /// <summary>Empreintes SHA-256 des fichiers de l'agent, a comparer avec ceux publies sur GitHub.</summary>
    public static IReadOnlyList<(string Fichier, string Sha256)> Empreintes() => new[] { "AuditAgent.cs", "Agent.ps1", "Installer-Agent.ps1" }
        .Select(f => (f, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Ressource(f)))))).ToList();

    public string Script(ServeurFichiers s, string code, string url)
    {
        var source = Ressource("AuditAgent.cs");
        var agent = Ressource("Agent.ps1");
        if (source.Contains("\n'@") || agent.Contains("\n'@")) throw new InvalidOperationException("Ressource de l'agent invalide.");
        return Ressource("Installer-Agent.ps1")
            .Replace("__SOURCE__", source.TrimEnd())
            .Replace("__AGENT__", agent.TrimEnd())
            .Replace("__SERVEUR__", s.Nom)
            .Replace("__GENERE__", DateTime.Now.ToString("dd/MM/yyyy HH:mm"))
            .Replace("__EXPIRE__", (s.InscriptionExpire ?? DateTime.UtcNow).ToLocalTime().ToString("dd/MM/yyyy HH:mm"))
            .Replace("__URL__", url)
            .Replace("__ID__", s.Id.ToString())
            .Replace("__CODE__", code)
            .Replace("\n", "\r\n");
    }
}
