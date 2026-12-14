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
            if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } s) return (null, new Refus(404, "Serveur inconnu."));
            if (s.InscriptionCodeHache is null || s.InscriptionExpire is null || s.InscriptionExpire < DateTime.UtcNow)
                return (null, new Refus(403, "Aucun code valide : générez un nouveau script depuis la plateforme."));
            var ok = code is not null && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Sha(code)), Encoding.ASCII.GetBytes(s.InscriptionCodeHache));
            if (!ok)
            {
                if (++s.InscriptionEchecs >= EchecsMax) { s.InscriptionCodeHache = null; s.InscriptionExpire = null; }
                _db.Serveurs.Update(s);
                _journal.Ecrire("Inscription d'agent refusée", $"{s.Nom} : code incorrect", "Agent");
                return (null, new Refus(403, "Code incorrect."));
            }
            var court = s.Nom.Split('.')[0];
            if (machine is null || !machine.Equals(court, StringComparison.OrdinalIgnoreCase))
                return (null, new Refus(403, $"Ce code est réservé au serveur {s.Nom}."));
            var cle = RandomNumberGenerator.GetBytes(32);
            s.AgentCleProtegee = _secrets.Proteger(Convert.ToBase64String(cle));
            s.AgentInscritLe = DateTime.UtcNow;
            s.AgentMachine = machine.ToUpperInvariant();
            s.AgentDernierHorodatage = 0;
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
            x.InscriptionCodeHache = null; x.InscriptionExpire = null;
            _db.Serveurs.Update(x);
        }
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
    }

    private sealed class Ligne
    {
        public string? o { get; set; }
        public string? c { get; set; }
        public string? d { get; set; }
        public string? t { get; set; }
        public List<string>? m { get; set; }
    }

    private static string Borne(string? v, int max) => v is null ? "" : v.Length <= max ? v : v[..max];

    private static string? Motif(string code) => code switch
    {
        "UTILISATEUR" => "Utilisateur au lieu d'un groupe",
        "ORDINATEUR" => "Compte ordinateur",
        "INCONNU" => "Type de compte inconnu",
        "ORPHELIN" => "SID orphelin (compte supprimé ou contrôleur injoignable)",
        _ when code.StartsWith("AUTRE_DOMAINE:") => $"Compte d'un autre domaine « {Borne(code["AUTRE_DOMAINE:".Length..], 64)} »",
        _ => null,
    };

    /// <summary>Controle sans le corps : agent inscrit, horodatage dans la tolerance et posterieur au dernier envoi.</summary>
    public Refus? PreControler(string? id, string? horodatage)
    {
        if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } x || x.AgentCleProtegee is null)
            return new Refus(401, "Agent inconnu ou révoqué.");
        if (!long.TryParse(horodatage, out var ts)) return new Refus(401, "Horodatage absent.");
        var moment = DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(ts, 0, 4102444800)).UtcDateTime;
        if ((DateTime.UtcNow - moment).Duration() > Tolerance) return new Refus(401, "Horloge du serveur décalée de plus de 15 minutes.");
        if (ts <= x.AgentDernierHorodatage) return new Refus(401, "Envoi rejoué.");
        return null;
    }

    public Refus? Recevoir(string? id, string? horodatage, string? signature, byte[] corps)
    {
        ServeurFichiers s;
        lock (_verrou)
        {
            if (Ids.Lire(id) is not { } oid || _db.Serveurs.FindById(oid) is not { } x || x.AgentCleProtegee is null)
                return new Refus(401, "Agent inconnu ou révoqué.");
            if (!long.TryParse(horodatage, out var ts)) return new Refus(401, "Horodatage absent.");
            var moment = DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(ts, 0, 4102444800)).UtcDateTime;
            if ((DateTime.UtcNow - moment).Duration() > Tolerance) return new Refus(401, "Horloge du serveur décalée de plus de 15 minutes.");
            if (ts <= x.AgentDernierHorodatage) return new Refus(401, "Envoi rejoué.");
            var cle = Convert.FromBase64String(_secrets.Lire(x.AgentCleProtegee) ?? "");
            var attendu = Convert.ToHexString(HMACSHA256.HashData(cle,
                Encoding.UTF8.GetBytes(horodatage + "\n" + Convert.ToHexString(SHA256.HashData(corps)).ToLowerInvariant()))).ToLowerInvariant();
            if (signature is null || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(attendu), Encoding.ASCII.GetBytes(signature.ToLowerInvariant())))
            {
                _journal.Ecrire("Envoi d'agent refusé", $"{x.Nom} : signature invalide", "Agent");
                return new Refus(401, "Signature invalide.");
            }
            x.AgentDernierHorodatage = ts;
            x.AgentDerniereRemontee = DateTime.UtcNow;
            _db.Serveurs.Update(x);
            s = x;
        }

        Envoi? e;
        try { e = JsonSerializer.Deserialize<Envoi>(corps, new JsonSerializerOptions { MaxDepth = 8 }); }
        catch (JsonException) { return new Refus(400, "Contenu illisible."); }
        if (e is null || e.v != 1) return new Refus(400, "Version de contenu inconnue.");

        var jour = DateTime.Now.Date;
        var mesure = CollecteAD.NouvelleMesure(jour, s.Nom, Categories.Permissions);
        mesure.Total = Math.Max(0, e.conformes);
        var anomalies = new List<Anomalie>();
        foreach (var l in (e.anomalies ?? new()).Take(20000))
        {
            var motifs = (l.m ?? new()).Take(5).Select(Motif).Where(x => x is not null).ToList();
            if (motifs.Count == 0) continue;
            var crit = (l.m ?? new()).Any(x => x.StartsWith("AUTRE_DOMAINE:")) ? Criticites.Eleve : Criticites.Moyen;
            CollecteAD.Compter(mesure, crit);
            var type = l.t == "Deny" ? "Deny" : "Allow";
            anomalies.Add(new Anomalie
            {
                Cible = s.Nom, Categorie = Categories.Permissions, Objet = Borne(l.o, 1000), Criticite = crit, Score = crit == Criticites.Eleve ? 50 : 20,
                Raisons = $"Compte « {Borne(l.c, 200)} », droits « {Borne(l.d, 200)} », « {type} » ; {string.Join(" ; ", motifs)}",
            });
        }
        // Anomalies au-dela du detail transmis : comptees comme « Moyen » pour que la courbe reste juste.
        var restantes = Math.Max(0, e.anomaliesTotal - anomalies.Count);
        mesure.Total += restantes; mesure.Anomalies += restantes; mesure.Moyen += restantes;

        _db.Mesures.Upsert(mesure);
        _db.Anomalies.DeleteMany(a => a.Cible == s.Nom && a.Categorie == Categories.Permissions);
        if (anomalies.Count > 0) _db.Anomalies.InsertBulk(anomalies);

        var resume = $"« {s.Nom} » (agent) : {mesure.Anomalies} anomalie(s) sur {mesure.Total} permissions explicites, {Math.Max(0, e.dossiers)} dossiers analysés.";
        var ex = new Execution { Debut = DateTime.UtcNow, Fin = DateTime.UtcNow, Declenchement = "Agent", Statut = e.erreurs > 0 ? "Terminé avec erreurs" : "Terminé" };
        ex.Messages.Add(resume);
        foreach (var m in (e.messages ?? new()).Take(21)) ex.Messages.Add(Borne(m, 500));
        _db.Executions.Insert(ex);
        return null;
    }

    // ------------------------------------------------------------------ Script d'installation

    private static string Ressource(string nom)
    {
        using var flux = typeof(AgentsNtfs).Assembly.GetManifestResourceStream("Agent." + nom) ?? throw new InvalidOperationException("Ressource absente : " + nom);
        using var lecteur = new StreamReader(flux, Encoding.UTF8);
        return lecteur.ReadToEnd().Replace("\r\n", "\n");
    }

    private static string Ps(string v) => "'" + v.Replace("'", "''") + "'";

    public string Script(ServeurFichiers s, string code, string url, string? empreinte, string heure)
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
        conformes = conformes.Distinct(StringComparer.OrdinalIgnoreCase).Where(c => Valider.Hote(c)).ToList();

        var source = Ressource("AuditAgent.cs");
        var scan = Ressource("Scan-NTFS.ps1");
        if (source.Contains("\n'@") || scan.Contains("\n'@")) throw new InvalidOperationException("Ressource de l'agent invalide.");
        return Ressource("Installer-Agent.ps1")
            .Replace("__SOURCE__", source.TrimEnd())
            .Replace("__SCAN__", scan.TrimEnd())
            .Replace("__SERVEUR__", s.Nom)
            .Replace("__GENERE__", DateTime.Now.ToString("dd/MM/yyyy HH:mm"))
            .Replace("__EXPIRE__", (s.InscriptionExpire ?? DateTime.UtcNow).ToLocalTime().ToString("dd/MM/yyyy HH:mm"))
            .Replace("__URL__", url)
            .Replace("__EMPREINTE__", empreinte ?? "")
            .Replace("__ID__", s.Id.ToString())
            .Replace("__CODE__", code)
            .Replace("__HEURE__", heure)
            .Replace("__RACINES__", string.Join(", ", s.Chemins.Select(Ps)))
            .Replace("__CONFORMES__", string.Join(", ", conformes.Select(Ps)))
            .Replace("\n", "\r\n");
    }
}
