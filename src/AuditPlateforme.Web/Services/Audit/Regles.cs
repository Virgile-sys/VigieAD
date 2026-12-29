using System.Text.RegularExpressions;
using AuditPlateforme.Web.Data;

namespace AuditPlateforme.Web.Services.Audit;

/// <summary>
/// Regles de risque reprises a l'identique des scripts Audit_account.ps1 (V3) et Audit_Computers.ps1 (V4).
/// Fonctions pures : aucune dependance a l'annuaire, donc verifiables partout.
/// </summary>
public static class Regles
{
    public sealed record Evaluation(int Score, string Criticite, IReadOnlyList<string> Raisons);

    public static string Usage(bool actif, int joursDepuis, int seuilInactif, int seuilObsolete, bool distinguerJamais)
    {
        if (!actif) return "Desactive";
        if (distinguerJamais && joursDepuis >= 9999) return "Jamais utilise";
        // Seuil a 0 = pas de seuil (choix possible pour les comptes utilisateurs).
        if (seuilObsolete > 0 && joursDepuis > seuilObsolete) return "Obsolete";
        if (seuilInactif > 0 && joursDepuis > seuilInactif) return "Inactif";
        return "Actif";
    }

    public sealed record Utilisateur(
        bool Actif, bool Privilegie, string Usage, bool MdpNExpireJamais, int AgeMdp, bool Spn,
        bool MdpNonRequis, bool SansPreAuth, bool DelegationNonContrainte, bool Expire,
        int JoursSansActivite = 0, int SeuilCritique = 0, bool JamaisConnecte = false, bool HorsOuAdministration = false,
        bool IgnorerMdpNExpireJamais = false, bool IgnorerAgeMdp = false, bool CompteKerberos = false, bool DansOuAdministration = false, bool AdministrateurIntegre = false, bool KerberosFaible = false);

    /// <summary>Compte systeme Kerberos : krbtgt (RID 502) ou krbtgt_NNNNN (controleurs en lecture seule). Desactive par conception.</summary>
    public static bool EstCompteKerberos(string? sam)
        => sam is not null && (sam.Equals("krbtgt", StringComparison.OrdinalIgnoreCase) || sam.StartsWith("krbtgt_", StringComparison.OrdinalIgnoreCase));

    public const int AgeMaxMdpKrbtgt = 180;

    public const string MessageKerberosFaible = "Kerberos RC4/DES uniquement : refusé par les contrôleurs de domaine à jour depuis 2026 (KB5073381). Activez AES (msDS-SupportedEncryptionTypes) puis changez le mot de passe";

    /// <summary>
    /// Compte limite a des chiffrements Kerberos obsoletes : USE_DES_KEY_ONLY (UAC 0x200000), ou msDS-SupportedEncryptionTypes
    /// renseigne sans AES128 (0x8) ni AES256 (0x10). Attribut absent ou a 0 : valeurs par defaut du domaine, non signale.
    /// </summary>
    public static bool EstKerberosFaible(long uac, long? typesChiffrement, string? sam)
    {
        if (sam is not null && sam.EndsWith('$')) return false;
        if ((uac & 0x200000) != 0) return true;
        return typesChiffrement is { } t && t != 0 && (t & 0x18) == 0;
    }

    public static Evaluation EvaluerUtilisateur(Utilisateur u)
    {
        // krbtgt : jamais « a nettoyer » (le supprimer ou le reactiver casserait Kerberos). Seul controle utile : la rotation de son
        // mot de passe (un ancien mot de passe krbtgt vole permet de forger des Golden Tickets).
        if (u.CompteKerberos)
            return u.AgeMdp >= AgeMaxMdpKrbtgt && u.AgeMdp < 9999
                ? new Evaluation(20, Criticites.Moyen, new[] { $"Mot de passe du compte krbtgt non renouvelé depuis {u.AgeMdp} jours : à renouveler deux fois (Golden Ticket). Ne jamais supprimer ni activer ce compte" })
                : new Evaluation(0, Criticites.Info, new[] { "Compte système Kerberos, désactivé par conception : ne jamais le supprimer ni l'activer" });

        // Administrateur integre (RID 500) : compte de secours. Ne pas l'utiliser (ou le desactiver) est la bonne pratique :
        // l'inactivite, l'absence de connexion, « n'expire jamais » et l'emplacement par defaut (CN=Users) ne sont pas des anomalies.
        // Restent comptes : anciennete du mot de passe (a renouveler au moins une fois par an), SPN, delegation, pre-auth, mot de passe non requis.
        if (u.AdministrateurIntegre)
        {
            if (!u.Actif) return new Evaluation(0, Criticites.Info, new[] { "Compte Administrateur intégré désactivé (bonne pratique)" });
            u = u with { Usage = "Actif", Privilegie = false, MdpNExpireJamais = false, HorsOuAdministration = false, SeuilCritique = 0 };
        }
        if (!u.Actif)
            return u.Privilegie
                ? new Evaluation(25, Criticites.ANettoyer, new[] { "Compte désactivé mais toujours membre d'un groupe à privilèges (non nettoyé)" })
                : new Evaluation(0, Criticites.Info, new[] { "Compte désactivé" });

        var score = 0;
        var r = new List<string>();
        // Compte a privileges range dans une OU d'administration : situation attendue, 10 points seulement (pas une anomalie a lui seul).
        // Le privilege continue d'aggraver les autres facteurs (dormant, mot de passe ancien, SPN, delegation...).
        if (u.AdministrateurIntegre) { score += 10; r.Add("Compte Administrateur intégré (RID 500) : à réserver au secours, ne pas l'utiliser au quotidien"); }
        if (u.Privilegie && u.DansOuAdministration) { score += 10; r.Add("Compte d'administration (groupe à privilèges, dans une OU d'administration)"); }
        else if (u.Privilegie) { score += 35; r.Add("Membre d'un groupe à privilèges (AdminCount)"); }
        score += u.Usage switch { "Jamais utilise" => 25, "Obsolete" => 30, "Inactif" => 15, _ => 0 };
        if (u.Usage == "Jamais utilise") r.Add("Jamais connecté depuis la création");
        else if (u.Usage is "Obsolete" or "Inactif") r.Add(u.Usage == "Obsolete" ? "Compte obsolète (aucune connexion récente)" : "Compte inactif");
        if (u.Privilegie && u.Usage is ("Obsolete" or "Jamais utilise"))
        { score += 20; r.Add("Compte à privilèges dormant : surface d'attaque probablement oubliée"); }
        if (u.MdpNonRequis) { score += 30; r.Add("Mot de passe non requis sur le compte"); }
        if (u.SansPreAuth) { score += 30; r.Add("Pré-authentification Kerberos désactivée (AS-REP Roasting)"); }
        if (u.Spn) { score += 20; r.Add("SPN déclaré sur un compte utilisateur (kerberoastable)"); }
        if (u.DelegationNonContrainte) { score += 35; r.Add("Délégation Kerberos non contrainte activée"); }
        if (u.MdpNExpireJamais && !u.IgnorerMdpNExpireJamais) { score += 15; r.Add("Mot de passe configuré pour ne jamais expirer"); }
        if (u.KerberosFaible) { score += 35; r.Add(MessageKerberosFaible); }
        if (u.Expire) { score += 10; r.Add("Date d'expiration du compte dépassée mais compte toujours actif"); }
        if (u.Privilegie && u.HorsOuAdministration) { score += 15; r.Add("Compte à privilèges (AdminCount) situé hors des OU d'administration"); }
        // IgnorerAgeMdp (option, comptes de service non privilegies) : l'anciennete n'est plus comptee ; un mot de passe jamais defini l'est toujours.
        if (u.IgnorerAgeMdp && u.AgeMdp < 9999) { }
        else if (u.AgeMdp >= 365) { score += 15; r.Add(u.AgeMdp >= 9999 ? "Mot de passe jamais défini ou à changer" : $"Mot de passe non renouvelé depuis {u.AgeMdp} jours"); }
        else if (u.AgeMdp >= 180) { score += 8; r.Add($"Mot de passe vieux de {u.AgeMdp} jours"); }
        score = Math.Min(score, 100);

        var force = (u.Privilegie || u.AdministrateurIntegre) && (u.MdpNonRequis || u.SansPreAuth || u.Spn || u.DelegationNonContrainte);
        var dormantCritique = u.SeuilCritique > 0 && u.JoursSansActivite >= u.SeuilCritique;
        if (dormantCritique)
            r.Add(u.JamaisConnecte ? $"Jamais connecté et créé depuis plus de {u.SeuilCritique} jours (seuil critique)"
                                   : $"Aucune connexion depuis plus de {u.SeuilCritique} jours (seuil critique)");
        var crit = force || dormantCritique ? Criticites.Critique
            : score >= 60 ? Criticites.Critique
            : score >= 35 ? Criticites.Eleve
            : score >= 15 ? Criticites.Moyen
            : Criticites.Faible;
        // RC4/DES uniquement : le compte ne peut plus s'authentifier aupres des controleurs a jour (au moins ELEVE).
        if (u.KerberosFaible && crit is not Criticites.Critique) crit = Criticites.Eleve;
        if (force) r.Add("Criticité forcée : compte à privilèges + facteur de compromission direct");
        return new Evaluation(score, crit, r);
    }

    public static bool EstServeur(string? os) => CatalogueSystemes.EstServeur(os);

    /// <summary>
    /// Score d'un ordinateur : usage (inactif +20, obsolete +40) + points de sa famille de systeme + points « sans BitLocker »
    /// (regle poste ou serveur selon le systeme). Criticite : la plus haute entre le palier du score (60 CRITIQUE, 45 ELEVE, 15 MOYEN)
    /// et les criticites minimales des regles qui s'appliquent.
    /// </summary>
    public static Evaluation EvaluerOrdinateur(bool actif, string usage, bool bitlocker, RegleSysteme systeme, RegleSysteme sansCle,
        int joursSansActivite = 0, int seuilCritique = 0, bool jamaisConnecte = false)
    {
        if (!actif) return new Evaluation(0, Criticites.Info, new[] { "Ordinateur désactivé" });
        var score = 0;
        var r = new List<string>();
        var min = "";
        void Min(string c) { if (CatalogueSystemes.Rang(c) > CatalogueSystemes.Rang(min)) min = c; }
        if (!bitlocker && (sansCle.Points > 0 || sansCle.CriticiteMin != ""))
        { score += sansCle.Points; Min(sansCle.CriticiteMin); r.Add("Aucune clé de récupération BitLocker dans l'AD"); }
        if (usage == "Inactif") { score += 20; r.Add("Poste inactif"); }
        if (usage == "Obsolete") { score += 40; r.Add("Poste obsolète (aucune connexion récente)"); }
        if (systeme.Obsolete || systeme.Points > 0 || systeme.CriticiteMin != "")
        {
            score += systeme.Points; Min(systeme.CriticiteMin);
            r.Add(systeme.Obsolete ? "Système d'exploitation obsolète" : "Système d'exploitation à surveiller (paramétrage)");
        }
        score = Math.Min(score, 100);
        var crit = score >= 60 ? Criticites.Critique : score >= 45 ? Criticites.Eleve : score >= 15 ? Criticites.Moyen : Criticites.Faible;
        if (CatalogueSystemes.Rang(min) > CatalogueSystemes.Rang(crit)) crit = min;
        // Seuil critique : un ordinateur actif sans connexion depuis ce delai est CRITIQUE quel que soit son score.
        if (seuilCritique > 0 && joursSansActivite >= seuilCritique)
        {
            crit = Criticites.Critique;
            r.Add(jamaisConnecte ? $"Jamais connecté et créé depuis plus de {seuilCritique} jours (seuil critique)"
                                 : $"Aucune connexion depuis plus de {seuilCritique} jours (seuil critique)");
        }
        return new Evaluation(score, crit, r);
    }
}
