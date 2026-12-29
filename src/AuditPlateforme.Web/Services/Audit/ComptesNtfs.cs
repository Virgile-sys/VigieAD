using System.Diagnostics;
using System.DirectoryServices.Protocols;
using System.Text;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Comptes cites dans les droits NTFS, relus dans les domaines audites (lecture seule) :
/// nom des SID que le serveur de fichiers n'a pas su resoudre, et membres des groupes.
/// Tout est borne (nombre de comptes, de membres, duree) pour ne ralentir ni l'audit ni la page.
/// </summary>
public static class ComptesNtfs
{
    public const int MaxComptes = 1000;
    public const int MaxMembres = 200;
    public const int MaxSousGroupes = 50;
    private static readonly TimeSpan Budget = TimeSpan.FromMinutes(3);
    private static readonly TimeSpan DelaiRequete = TimeSpan.FromSeconds(20);

    /// <summary>Comptes et groupes standard d'un domaine (RID), en francais (traduits a l'affichage).</summary>
    public static readonly IReadOnlyDictionary<long, string> RidsConnus = new Dictionary<long, string>
    {
        [500] = "Administrateur", [501] = "Invité", [502] = "krbtgt",
        [512] = "Admins du domaine", [513] = "Utilisateurs du domaine", [514] = "Invités du domaine", [515] = "Ordinateurs du domaine",
        [516] = "Contrôleurs de domaine", [517] = "Éditeurs de certificats", [518] = "Administrateurs du schéma",
        [519] = "Administrateurs de l'entreprise", [520] = "Propriétaires créateurs de la stratégie de groupe",
        [521] = "Contrôleurs de domaine en lecture seule",
    };
    /// <summary>Groupes qui contiennent tous les comptes d'un type (par le groupe principal) : membres non listes.</summary>
    private static readonly HashSet<long> RidsTousComptes = new() { 513, 514, 515 };

    // ---------- SID

    /// <summary>SID texte (S-1-5-21-...) d'un SID binaire ; null s'il est illisible.</summary>
    public static string? SidTexte(byte[]? b)
    {
        if (b is null || b.Length < 8 || b.Length != 8 + 4 * b[1]) return null;
        long autorite = 0;
        for (var i = 2; i < 8; i++) autorite = (autorite << 8) | b[i];
        var sb = new StringBuilder("S-").Append(b[0]).Append('-').Append(autorite);
        for (var i = 0; i < b[1]; i++) sb.Append('-').Append(BitConverter.ToUInt32(b, 8 + 4 * i));
        return sb.ToString();
    }

    /// <summary>SID binaire d'un SID texte ; null s'il est mal forme.</summary>
    public static byte[]? SidBinaire(string sid)
    {
        var p = sid.Split('-');
        if (p.Length < 3 || p.Length > 18 || p[0] != "S" || !byte.TryParse(p[1], out var rev) || !long.TryParse(p[2], out var aut) || aut < 0 || aut > 0xFFFFFFFFFFFF) return null;
        var b = new byte[8 + 4 * (p.Length - 3)];
        b[0] = rev; b[1] = (byte)(p.Length - 3);
        for (var i = 0; i < 6; i++) b[7 - i] = (byte)(aut >> (8 * i));
        for (var i = 3; i < p.Length; i++)
        {
            if (!uint.TryParse(p[i], out var v)) return null;
            BitConverter.GetBytes(v).CopyTo(b, 8 + 4 * (i - 3));
        }
        return b;
    }

    public static string? Sid(SearchResultEntry e)
    {
        if (!e.Attributes.Contains("objectSid") || e.Attributes["objectSid"].Count == 0) return null;
        var v = e.Attributes["objectSid"].GetValues(typeof(byte[]));
        return v.Length > 0 ? SidTexte(v[0] as byte[]) : null;
    }

    /// <summary>RID (dernier nombre) d'un SID texte ; -1 sinon.</summary>
    public static long Rid(string sid) => long.TryParse(sid[(sid.LastIndexOf('-') + 1)..], out var r) ? r : -1;

    /// <summary>SID texte d'un compte de domaine (S-1-5-21-...) : le releve ne contient que des chiffres et des tirets.</summary>
    public static bool EstSidDomaine(string v) => v.StartsWith("S-1-5-21-", StringComparison.Ordinal) && v.All(c => char.IsAsciiDigit(c) || c == '-' || c == 'S');

    /// <summary>Valeur echappee pour un filtre LDAP (RFC 4515).</summary>
    private static string Echapper(string v)
    {
        var sb = new StringBuilder(v.Length + 8);
        foreach (var c in v)
            sb.Append(c switch { '\\' => @"\5c", '*' => @"\2a", '(' => @"\28", ')' => @"\29", '\0' => @"\00", _ => c.ToString() });
        return sb.ToString();
    }

    private static string EchapperBinaire(byte[] b) => string.Concat(b.Select(x => "\\" + x.ToString("x2")));

    // ---------- Lecture dans un domaine (pendant l'audit du domaine)

    /// <summary>
    /// Relit les comptes cites dans les droits NTFS qui appartiennent a ce domaine (nom « NETBIOS\x » ou SID du domaine).
    /// </summary>
    public static List<CompteNtfs> Lire(LdapConnection cx, string nc, DomaineAD d, string? netbios, string? sidDomaine, IEnumerable<string> releves,
        int? comptesDomaine, int? ordinateursDomaine, List<string> messages, CancellationToken ct)
    {
        var chrono = Stopwatch.StartNew();
        var resultat = new List<CompteNtfs>();
        var vus = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var limite = false;
        foreach (var releve in releves)
        {
            if (resultat.Count >= MaxComptes || chrono.Elapsed > Budget) { limite = true; break; }
            ct.ThrowIfCancellationRequested();
            if (releve.Length == 0 || releve.Length > 300 || !vus.Add(releve)) continue;
            string filtre;
            if (sidDomaine is not null && EstSidDomaine(releve) && releve.StartsWith(sidDomaine + "-", StringComparison.Ordinal))
            {
                if (SidBinaire(releve) is not { } bin) continue;
                filtre = $"(objectSid={EchapperBinaire(bin)})";
            }
            else if (netbios is not null && releve.StartsWith(netbios + "\\", StringComparison.OrdinalIgnoreCase) && releve.Length > netbios.Length + 1)
                filtre = $"(sAMAccountName={Echapper(releve[(netbios.Length + 1)..])})";
            else continue;

            var c = new CompteNtfs { Id = releve.ToLowerInvariant(), Domaine = d.Nom, Le = DateTime.UtcNow };
            var rep = Envoyer(cx, new SearchRequest(nc, filtre, SearchScope.Subtree, "sAMAccountName", "objectClass", "objectSid", "userAccountControl") { SizeLimit = 1 }, out _);
            var e = rep?.Entries.Count > 0 ? rep.Entries[0] : null;
            if (e is null)
            {
                if (!EstSidDomaine(releve)) continue; // nom introuvable : le serveur l'a pourtant resolu, on n'invente rien
                var rid = Rid(releve);
                c.Sid = releve; c.Type = "Supprime";
                c.Nom = RidsConnus.TryGetValue(rid, out var std) ? std : "";
                resultat.Add(c);
                continue;
            }
            var classes = e.Attributes.Contains("objectClass") ? e.Attributes["objectClass"].GetValues(typeof(string)).Cast<string>().ToList() : new();
            c.Sid = Sid(e) ?? "";
            c.Nom = (netbios ?? d.Nom) + "\\" + (Annuaire.Texte(e, "sAMAccountName") ?? "");
            c.Type = classes.Contains("group", StringComparer.OrdinalIgnoreCase) ? "Groupe" : classes.Contains("computer", StringComparer.OrdinalIgnoreCase) ? "Ordinateur" : "Utilisateur";
            c.Actif = (Annuaire.Entier(e, "userAccountControl") & 0x2) == 0;
            if (c.Type == "Groupe")
            {
                var rid = Rid(c.Sid);
                if (RidsTousComptes.Contains(rid))
                {
                    c.TousLesComptes = true;
                    c.Total = (rid == 515 ? ordinateursDomaine : comptesDomaine) ?? 0;
                }
                else Membres(cx, nc, e.DistinguishedName, c);
            }
            resultat.Add(c);
        }
        if (limite) messages.Add($"« {d.Nom} » : comptes des droits NTFS relus en partie (au plus {MaxComptes} comptes ou {Budget.TotalMinutes:0} minutes)");
        return resultat;
    }

    /// <summary>Comptes membres (directs et imbriques, regle LDAP_MATCHING_RULE_IN_CHAIN) et sous-groupes directs, bornes.</summary>
    private static void Membres(LdapConnection cx, string nc, string dn, CompteNtfs c)
    {
        var dnEchappe = Echapper(dn);
        var rep = Envoyer(cx, new SearchRequest(nc, $"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={dnEchappe}))",
            SearchScope.Subtree, "sAMAccountName", "displayName", "userAccountControl") { SizeLimit = MaxMembres + 1 }, out var partiel);
        if (rep is not null)
        {
            foreach (SearchResultEntry m in rep.Entries)
            {
                if (c.Membres.Count >= MaxMembres) { partiel = true; break; }
                c.Membres.Add(new MembreNtfs
                {
                    Identifiant = Annuaire.Texte(m, "sAMAccountName") ?? "", NomAffiche = Annuaire.Texte(m, "displayName"),
                    Actif = (Annuaire.Entier(m, "userAccountControl") & 0x2) == 0,
                });
            }
        }
        else partiel = true;
        c.Membres = c.Membres.OrderBy(m => m.NomAffiche ?? m.Identifiant, StringComparer.CurrentCultureIgnoreCase).ToList();
        c.Total = c.Membres.Count;
        c.Tronque = partiel;
        var sg = Envoyer(cx, new SearchRequest(nc, $"(&(objectClass=group)(memberOf={dnEchappe}))", SearchScope.Subtree, "sAMAccountName") { SizeLimit = MaxSousGroupes }, out _);
        if (sg is not null)
            foreach (SearchResultEntry g in sg.Entries) if (Annuaire.Texte(g, "sAMAccountName") is { } n) c.SousGroupes.Add(n);
        c.SousGroupes.Sort(StringComparer.CurrentCultureIgnoreCase);
    }

    /// <summary>Requete bornee : une limite atteinte (taille, duree) renvoie les entrees deja lues et marque le resultat partiel.</summary>
    private static SearchResponse? Envoyer(LdapConnection cx, SearchRequest req, out bool partiel)
    {
        partiel = false;
        req.TimeLimit = DelaiRequete;
        try { return (SearchResponse)cx.SendRequest(req, DelaiRequete + TimeSpan.FromSeconds(5)); }
        catch (DirectoryOperationException ex) when (ex.Response is SearchResponse sr && sr.ResultCode is ResultCode.SizeLimitExceeded or ResultCode.TimeLimitExceeded or ResultCode.AdminLimitExceeded)
        { partiel = true; return sr; }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject) { return null; }
        catch (LdapException ex) when (ex.ErrorCode == 85) { partiel = true; return null; } // delai depasse
    }

    // ---------- Affichage

    /// <summary>Description d'un compte des droits NTFS pour le panneau de detail (textes francais, traduits a l'affichage).</summary>
    public sealed record Vue(string Nom, string? Sid, string Type, string? Explication, bool Alerte, CompteNtfs? Info, string? Special);

    /// <summary>Groupes speciaux de Windows (nom anglais ou francais, tel que resolu par le serveur) et leur portee.</summary>
    private static readonly (string[] Noms, string Texte)[] Speciaux =
    {
        (new[] { "everyone", "tout le monde" }, "Groupe spécial Windows : tous les comptes, invités compris."),
        (new[] { "authenticated users", "utilisateurs authentifiés" }, "Groupe spécial Windows : tous les comptes authentifiés, de tous les domaines approuvés."),
        (new[] { "users", "utilisateurs" }, "Groupe local du serveur : contient en général Utilisateurs du domaine."),
        (new[] { "guests", "invités" }, "Groupe local du serveur : invités."),
        (new[] { "anonymous logon", "ouverture de session anonyme" }, "Groupe spécial Windows : connexions anonymes."),
        (new[] { "network", "réseau" }, "Groupe spécial Windows : tout accès par le réseau."),
        (new[] { "interactive", "interactif" }, "Groupe spécial Windows : toute session ouverte sur le serveur."),
    };

    public static Vue Decrire(string releve, IReadOnlyDictionary<string, CompteNtfs> connus, IReadOnlyList<DomaineAD> domaines)
    {
        connus.TryGetValue(releve.ToLowerInvariant(), out var info);
        var sidDomaine = EstSidDomaine(releve);
        if (info is not null)
        {
            if (info.Type == "Supprime")
                return new Vue(info.Nom.Length > 0 ? $"{info.Nom} ({info.Domaine})" : "Compte introuvable", releve, "Inconnu",
                    info.Nom.Length > 0 ? $"Compte standard du domaine audité {info.Domaine}, introuvable lors du dernier audit du domaine."
                        : $"Ce SID appartient au domaine {info.Domaine}, mais aucun compte ne le porte plus : le compte a été supprimé. Ce droit peut être retiré.", true, info, null);
            if (sidDomaine)
                return new Vue(info.Nom, releve, info.Type, $"Nom retrouvé par VigieAD dans le domaine audité {info.Domaine} : le serveur de fichiers, lui, n'a pas su le résoudre.", false, info, null);
            return new Vue(releve, null, info.Type, null, false, info, null);
        }
        if (sidDomaine)
        {
            var d = domaines.FirstOrDefault(x => x.Sid is { Length: > 0 } s && releve.StartsWith(s + "-", StringComparison.Ordinal));
            if (d is null)
                return new Vue("Domaine inconnu", releve, "Inconnu", "Ce SID ne correspond à aucun domaine audité par VigieAD : ancien domaine, relation d'approbation supprimée, ou domaine non déclaré dans Configuration > Domaines.", true, null, null);
            if (RidsConnus.TryGetValue(Rid(releve), out var std))
                return new Vue($"{std} ({d.Nom})", releve, Rid(releve) < 512 ? "Utilisateur" : "Groupe", $"Nom retrouvé par VigieAD : compte standard du domaine audité {d.Nom}. Le serveur de fichiers, lui, n'a pas su le résoudre.", false, null, null);
            return new Vue($"Compte du domaine {d.Nom}", releve, "Inconnu", "Ce SID appartient à un domaine audité : son nom sera recherché au prochain audit du domaine.", false, null, null);
        }
        var court = releve[(releve.LastIndexOf('\\') + 1)..].ToLowerInvariant();
        var special = Speciaux.FirstOrDefault(s => s.Noms.Contains(court)).Texte;
        return new Vue(releve, null, special is not null ? "Groupe" : "", null, false, null, special);
    }
}
