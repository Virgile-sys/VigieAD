using System.DirectoryServices.Protocols;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>Collecte des comptes utilisateurs et ordinateurs d'un domaine (lecture seule, LDAP chiffre).</summary>
public sealed class CollecteAD
{
    private const int Uac_Desactive = 0x2, Uac_MdpNonRequis = 0x20, Uac_MdpNExpireJamais = 0x10000,
        Uac_DelegationNonContrainte = 0x80000, Uac_SansPreAuth = 0x400000;

    public sealed record Resultat(Mesure? Utilisateurs, Mesure? Ordinateurs, List<Anomalie> Anomalies, string? NetBIOS, List<string> Messages, List<Poste>? Postes = null, List<CompteUtilisateur>? Comptes = null,
        string? Sid = null, List<CompteNtfs>? ComptesNtfs = null);

    public Resultat Collecter(DomaineAD d, System.Net.NetworkCredential cred, Parametres p, DateTime jour, CancellationToken ct, Action<string>? etape = null,
        IReadOnlyCollection<string>? comptesNtfs = null)
    {
        etape ??= _ => { };
        var messages = new List<string>();
        var anomalies = new List<Anomalie>();
        etape($"connexion au contrôleur {Annuaire.NomControleur(d)}");
        using var cx = Annuaire.Ouvrir(Annuaire.NomControleur(d), cred, TimeSpan.FromMinutes(2));

        var racine = (SearchResponse)cx.SendRequest(new SearchRequest("", "(objectClass=*)", SearchScope.Base, "defaultNamingContext", "configurationNamingContext"));
        var nc = Annuaire.Texte(racine.Entries[0], "defaultNamingContext");
        if (nc is null || !nc.Equals(Annuaire.NomDistinctif(d.Nom), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Le contrôleur « {d.ControleurDomaine} » ne sert pas le domaine « {d.Nom} ».");

        string? netbios = null;
        try
        {
            var conf = Annuaire.Texte(racine.Entries[0], "configurationNamingContext");
            var rep = (SearchResponse)cx.SendRequest(new SearchRequest("CN=Partitions," + conf,
                $"(&(objectClass=crossRef)(nCName={nc}))", SearchScope.OneLevel, "nETBIOSName"));
            if (rep.Entries.Count > 0) netbios = Annuaire.Texte(rep.Entries[0], "nETBIOSName");
        }
        catch (DirectoryException) { messages.Add($"« {d.Nom} » : nom NetBIOS non lu"); }

        // SID du domaine : nomme les SID que les serveurs de fichiers ne savent pas resoudre (domaine non joignable depuis le serveur).
        string? sidDomaine = null;
        try
        {
            var rs = (SearchResponse)cx.SendRequest(new SearchRequest(nc, "(objectClass=*)", SearchScope.Base, "objectSid"));
            if (rs.Entries.Count > 0) sidDomaine = ComptesNtfs.Sid(rs.Entries[0]);
        }
        catch (DirectoryException) { messages.Add($"« {d.Nom} » : SID du domaine non lu"); }

        var maintenant = DateTime.UtcNow;
        int Jours(DateTime? dt) => dt is null ? 9999 : Math.Max(0, (int)(maintenant - dt.Value).TotalDays);

        Mesure? mu = null, mo = null;
        List<Poste>? postes = null;
        List<CompteUtilisateur>? comptes = null;
        if (d.AuditComptes)
        {
            mu = NouvelleMesure(jour, d.Nom, Categories.Utilisateurs);
            comptes = new List<CompteUtilisateur>();
            var classement = new ClassementComptes(p);
            var seuilObsolete = p.ComptesJoursObsolete ?? p.JoursObsolete;
            etape("lecture des comptes utilisateurs");
            // sAMAccountType=805306368 : comptes utilisateurs normaux seulement. Exclut les comptes d'approbation interdomaines
            // (NOM$, UAC 0x800, type 805306370) : faux positifs « mot de passe non requis », et ne jamais les desactiver (casse les trusts).
            foreach (var e in Annuaire.Chercher(cx, nc, "(&(objectCategory=person)(objectClass=user)(sAMAccountType=805306368))",
                new[] { "sAMAccountName", "userAccountControl", "lastLogonTimestamp", "pwdLastSet", "adminCount", "servicePrincipalName", "accountExpires",
                    "displayName", "userPrincipalName", "whenCreated", "description", "objectSid", "msDS-SupportedEncryptionTypes" }, ct))
            {
                var uac = Annuaire.Entier(e, "userAccountControl");
                if ((uac & 0x800) != 0) continue; // INTERDOMAIN_TRUST_ACCOUNT (double protection)
                var actif = (uac & Uac_Desactive) == 0;
                var expiration = Annuaire.Date(e, "accountExpires");
                var connexion = Annuaire.Date(e, "lastLogonTimestamp");
                var mdp = Annuaire.Date(e, "pwdLastSet");
                var cree = Annuaire.DateGeneralisee(e, "whenCreated");
                var virguleU = e.DistinguishedName.IndexOf(',');
                var emplacement = virguleU > 0 ? e.DistinguishedName[(virguleU + 1)..] : "";
                var u = new Regles.Utilisateur(
                    Actif: actif,
                    Privilegie: Annuaire.Entier(e, "adminCount") == 1,
                    Usage: Regles.Usage(actif, Jours(connexion), p.ComptesJoursInactif ?? p.JoursInactif, seuilObsolete, true),
                    MdpNExpireJamais: (uac & Uac_MdpNExpireJamais) != 0,
                    AgeMdp: Jours(mdp),
                    Spn: Annuaire.Present(e, "servicePrincipalName"),
                    MdpNonRequis: (uac & Uac_MdpNonRequis) != 0,
                    SansPreAuth: (uac & Uac_SansPreAuth) != 0,
                    DelegationNonContrainte: (uac & Uac_DelegationNonContrainte) != 0,
                    Expire: expiration is not null && expiration < maintenant,
                    // Jamais connecte : l'anciennete compte depuis la creation (un compte cree hier n'est pas critique).
                    JoursSansActivite: connexion is not null ? Jours(connexion) : cree is not null ? Jours(cree) : 0,
                    SeuilCritique: p.ComptesJoursCritique,
                    JamaisConnecte: connexion is null,
                    HorsOuAdministration: classement.OuAdministrateursConfigurees && classement.Type(emplacement) != ClassementComptes.Administrateur,
                    IgnorerMdpNExpireJamais: p.ComptesIgnorerMdpNExpireJamais && classement.Type(emplacement) == ClassementComptes.Service,
                    // Jamais pour un compte a privileges (AdminCount) : cible privilegiee du Kerberoasting si son mot de passe est ancien.
                    IgnorerAgeMdp: p.ComptesIgnorerMdpNExpireJamais && p.ComptesIgnorerAgeMdpServices && classement.Type(emplacement) == ClassementComptes.Service
                                   && Annuaire.Entier(e, "adminCount") != 1,
                    CompteKerberos: Regles.EstCompteKerberos(Annuaire.Texte(e, "sAMAccountName")),
                    DansOuAdministration: classement.Type(emplacement) == ClassementComptes.Administrateur,
                    AdministrateurIntegre: Annuaire.Rid(e) == 500,
                    KerberosFaible: Regles.EstKerberosFaible(uac, Annuaire.Present(e, "msDS-SupportedEncryptionTypes") ? Annuaire.Entier(e, "msDS-SupportedEncryptionTypes") : null,
                        Annuaire.Texte(e, "sAMAccountName")));
                var ev = Regles.EvaluerUtilisateur(u);
                Compter(mu, ev.Criticite);
                comptes.Add(new CompteUtilisateur
                {
                    Cible = d.Nom, Identifiant = Annuaire.Texte(e, "sAMAccountName") ?? e.DistinguishedName, NomAffiche = Annuaire.Texte(e, "displayName"),
                    Upn = Annuaire.Texte(e, "userPrincipalName"), Actif = actif,
                    // Administrateur integre (RID 500) : ne pas s'en servir est la bonne pratique, il n'est donc ni inactif ni obsolete.
                    Usage = u.AdministrateurIntegre && actif && u.Usage is "Inactif" or "Obsolete" or "Jamais utilise" ? "Secours" : u.Usage, Privilegie = u.Privilegie,
                    MdpNExpireJamais = u.MdpNExpireJamais, Spn = u.Spn, DerniereConnexion = connexion, MdpChange = mdp,
                    Cree = cree, Emplacement = emplacement,
                    Description = Annuaire.Texte(e, "description"), Criticite = ev.Criticite, Score = ev.Score, Raisons = string.Join(" ; ", ev.Raisons),
                    CollecteLe = maintenant,
                });
                if (Criticites.EstAnomalie(ev.Criticite))
                    anomalies.Add(new Anomalie { Cible = d.Nom, Categorie = Categories.Utilisateurs, Objet = Annuaire.Texte(e, "sAMAccountName") ?? e.DistinguishedName,
                        Criticite = ev.Criticite, Score = ev.Score, Raisons = string.Join(" ; ", ev.Raisons) });
            }
            etape($"{comptes.Count} compte(s) utilisateur(s) lu(s)");
        }

        if (d.AuditOrdinateurs)
        {
            mo = NouvelleMesure(jour, d.Nom, Categories.Ordinateurs);
            postes = new List<Poste>();
            var regles = CatalogueSystemes.Effectives(p);
            var typeOu = new ClassementOrdinateurs(p);
            var cles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            etape("lecture des clés de récupération BitLocker");
            try
            {
                foreach (var e in Annuaire.Chercher(cx, nc, "(objectClass=msFVE-RecoveryInformation)", new[] { "cn" }, ct))
                {
                    var i = e.DistinguishedName.IndexOf(',');
                    if (i > 0) cles.Add(e.DistinguishedName[(i + 1)..]);
                }
            }
            catch (DirectoryOperationException ex) { messages.Add($"« {d.Nom} » : clés BitLocker non lisibles « {ex.Message} »"); }
            etape($"{cles.Count} clé(s) BitLocker lue(s) ; lecture des ordinateurs");

            foreach (var e in Annuaire.Chercher(cx, nc, "(objectCategory=computer)",
                new[] { "name", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp", "userAccountControl", "dNSHostName", "whenCreated", "description" }, ct))
            {
                var actif = (Annuaire.Entier(e, "userAccountControl") & Uac_Desactive) == 0;
                var os = Annuaire.Texte(e, "operatingSystem");
                var derniere = Annuaire.Date(e, "lastLogonTimestamp");
                var usage = Regles.Usage(actif, Jours(derniere), p.JoursInactif, p.JoursObsolete, false);
                var bitlocker = cles.Contains(e.DistinguishedName);
                var famille = regles[CatalogueSystemes.Famille(os)];
                // Regle BitLocker d'apres le systeme (un poste range dans l'OU des serveurs reste evalue comme un poste).
                var sansCle = regles[CatalogueSystemes.EstServeur(os) ? CatalogueSystemes.ServeurSansBitlocker : CatalogueSystemes.PosteSansBitlocker];
                var creePoste = Annuaire.DateGeneralisee(e, "whenCreated");
                // Jamais connecte : l'anciennete compte depuis la creation (un poste joint hier n'est pas critique).
                var ev = Regles.EvaluerOrdinateur(actif, usage, bitlocker, famille, sansCle,
                    derniere is not null ? Jours(derniere) : creePoste is not null ? Jours(creePoste) : 0, p.OrdinateursJoursCritique, derniere is null);
                Compter(mo, ev.Criticite);
                var virgule = e.DistinguishedName.IndexOf(',');
                var emplacementPoste = virgule > 0 ? e.DistinguishedName[(virgule + 1)..] : "";
                postes.Add(new Poste
                {
                    Cible = d.Nom, Nom = Annuaire.Texte(e, "name") ?? e.DistinguishedName, NomDns = Annuaire.Texte(e, "dNSHostName"),
                    Systeme = os, VersionSysteme = Annuaire.Texte(e, "operatingSystemVersion"),
                    Serveur = typeOu.EstServeur(emplacementPoste, os), SystemeObsolete = famille.Obsolete, Actif = actif, Usage = usage,
                    DerniereConnexion = derniere, Cree = creePoste, BitLocker = bitlocker,
                    Emplacement = emplacementPoste, Description = Annuaire.Texte(e, "description"),
                    Criticite = ev.Criticite, Score = ev.Score, Raisons = string.Join(" ; ", ev.Raisons), CollecteLe = maintenant,
                });
                if (Criticites.EstAnomalie(ev.Criticite))
                    anomalies.Add(new Anomalie { Cible = d.Nom, Categorie = Categories.Ordinateurs, Objet = Annuaire.Texte(e, "name") ?? e.DistinguishedName,
                        Criticite = ev.Criticite, Score = ev.Score, Raisons = string.Join(" ; ", ev.Raisons.Append($"Système « {os ?? "?"} »")) });
            }
        }
        if (postes is not null) etape($"{postes.Count} ordinateur(s) lu(s)");

        List<CompteNtfs>? lusNtfs = null;
        if (comptesNtfs is { Count: > 0 })
        {
            etape("lecture des comptes et groupes cités dans les droits des serveurs de fichiers");
            try
            {
                lusNtfs = ComptesNtfs.Lire(cx, nc, d, netbios ?? d.NomNetBIOS, sidDomaine, comptesNtfs, comptes?.Count, postes?.Count, messages, ct);
                etape($"{lusNtfs.Count} compte(s) des droits NTFS relu(s)");
            }
            catch (DirectoryException ex) { messages.Add($"« {d.Nom} » : comptes des droits NTFS non relus « {ex.Message} »"); }
        }
        return new Resultat(mu, mo, anomalies, netbios, messages, postes, comptes, sidDomaine, lusNtfs);
    }

    public static Mesure NouvelleMesure(DateTime jour, string cible, string categorie)
        => new() { Id = Mesure.Cle(jour, cible, categorie), Jour = jour, Cible = cible, Categorie = categorie };

    public static void Compter(Mesure m, string criticite)
    {
        m.Total++;
        switch (criticite)
        {
            case Criticites.Critique: m.Critique++; break;
            case Criticites.Eleve: m.Eleve++; break;
            case Criticites.Moyen: m.Moyen++; break;
            case Criticites.ANettoyer: m.ANettoyer++; break;
        }
        if (Criticites.EstAnomalie(criticite)) m.Anomalies++;
    }
}
