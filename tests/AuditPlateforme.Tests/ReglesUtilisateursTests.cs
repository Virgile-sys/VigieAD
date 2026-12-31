using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services.Audit;

namespace AuditPlateforme.Tests;

/// <summary>Score et criticite des comptes utilisateurs : chaque regle seule, puis les combinaisons sensibles.</summary>
public class ReglesUtilisateursTests
{
    /// <summary>Compte actif sans aucune anomalie ; chaque test ne modifie que ce qu'il verifie.</summary>
    private static readonly Regles.Utilisateur Sain = new(
        Actif: true, Privilegie: false, Usage: "Actif", MdpNExpireJamais: false, AgeMdp: 30, Spn: false,
        MdpNonRequis: false, SansPreAuth: false, DelegationNonContrainte: false, Expire: false);

    private static void Verifier(Regles.Utilisateur u, int score, string criticite)
    {
        var e = Regles.EvaluerUtilisateur(u);
        Assert.Equal(score, e.Score);
        Assert.Equal(criticite, e.Criticite);
    }

    [Fact]
    public void Un_compte_sain_n_a_ni_score_ni_raison()
    {
        Verifier(Sain, 0, Criticites.Faible);
        Assert.Empty(Regles.EvaluerUtilisateur(Sain).Raisons);
    }

    [Fact]
    public void Chaque_faiblesse_seule_a_le_score_attendu()
    {
        Verifier(Sain with { MdpNonRequis = true }, 30, Criticites.Moyen);
        Verifier(Sain with { SansPreAuth = true }, 30, Criticites.Moyen);
        Verifier(Sain with { Spn = true }, 20, Criticites.Moyen);
        Verifier(Sain with { DelegationNonContrainte = true }, 35, Criticites.Eleve);
        Verifier(Sain with { MdpNExpireJamais = true }, 15, Criticites.Moyen);
        Verifier(Sain with { Expire = true }, 10, Criticites.Faible);
        Verifier(Sain with { KerberosFaible = true }, 35, Criticites.Eleve);
    }

    [Theory]
    [InlineData(179, 0)]
    [InlineData(180, 8)]
    [InlineData(364, 8)]
    [InlineData(365, 15)]
    [InlineData(9999, 15)]
    public void L_age_du_mot_de_passe_compte_par_paliers(int age, int score)
        => Assert.Equal(score, Regles.EvaluerUtilisateur(Sain with { AgeMdp = age }).Score);

    [Fact]
    public void Ignorer_l_age_ne_masque_pas_un_mot_de_passe_jamais_defini()
    {
        Verifier(Sain with { IgnorerAgeMdp = true, AgeMdp = 500 }, 0, Criticites.Faible);
        Verifier(Sain with { IgnorerAgeMdp = true, AgeMdp = 9999 }, 15, Criticites.Moyen);
    }

    [Fact]
    public void Un_compte_a_privileges_est_moins_penalise_dans_une_OU_d_administration()
    {
        Verifier(Sain with { Privilegie = true }, 35, Criticites.Eleve);
        Verifier(Sain with { Privilegie = true, HorsOuAdministration = true }, 50, Criticites.Eleve);
        Verifier(Sain with { Privilegie = true, DansOuAdministration = true }, 10, Criticites.Faible);
    }

    [Fact]
    public void Privileges_et_compromission_directe_forcent_la_criticite_critique()
        => Verifier(Sain with { Privilegie = true, DansOuAdministration = true, Spn = true }, 30, Criticites.Critique);

    [Fact]
    public void Un_compte_a_privileges_dormant_est_critique()
        => Verifier(Sain with { Privilegie = true, Usage = "Obsolete" }, 85, Criticites.Critique);

    [Fact]
    public void Le_score_est_plafonne_a_100()
        => Verifier(Sain with { Privilegie = true, MdpNonRequis = true, SansPreAuth = true, Spn = true, DelegationNonContrainte = true }, 100, Criticites.Critique);

    [Theory]
    [InlineData(364, Criticites.Faible)]
    [InlineData(365, Criticites.Critique)]
    public void Le_seuil_critique_s_applique_quel_que_soit_le_score(int jours, string criticite)
        => Verifier(Sain with { JoursSansActivite = jours, SeuilCritique = 365 }, 0, criticite);

    [Fact]
    public void Un_compte_desactive_n_est_signale_que_s_il_garde_des_privileges()
    {
        Verifier(Sain with { Actif = false, Spn = true }, 0, Criticites.Info);
        Verifier(Sain with { Actif = false, Privilegie = true }, 25, Criticites.ANettoyer);
    }

    // ---------- Comptes integres

    [Theory]
    [InlineData(179, 0, Criticites.Info)]
    [InlineData(180, 20, Criticites.Moyen)]
    [InlineData(9999, 0, Criticites.Info)]
    public void Krbtgt_n_est_jamais_a_nettoyer_seule_la_rotation_compte(int age, int score, string criticite)
        => Verifier(Sain with { Actif = false, Privilegie = true, CompteKerberos = true, AgeMdp = age }, score, criticite);

    [Theory]
    [InlineData("krbtgt", true)]
    [InlineData("KRBTGT_12345", true)]
    [InlineData("krbtgt-test", false)]
    [InlineData(null, false)]
    public void Reconnaissance_des_comptes_krbtgt(string? sam, bool attendu)
        => Assert.Equal(attendu, Regles.EstCompteKerberos(sam));

    [Fact]
    public void L_administrateur_integre_inutilise_n_est_pas_une_anomalie()
    {
        var rid500 = Sain with { AdministrateurIntegre = true, Privilegie = true };
        Verifier(rid500 with { Actif = false }, 0, Criticites.Info);
        Verifier(rid500 with { Usage = "Jamais utilise", MdpNExpireJamais = true, HorsOuAdministration = true, JoursSansActivite = 900, SeuilCritique = 365 }, 10, Criticites.Faible);
        Verifier(rid500 with { Spn = true }, 30, Criticites.Critique);
    }

    // ---------- Chiffrements Kerberos

    [Theory]
    [InlineData(0x200L, null, "jean", false)]      // attribut absent : valeurs du domaine
    [InlineData(0x200L, 0L, "jean", false)]
    [InlineData(0x200L, 0x4L, "jean", true)]       // RC4 seul
    [InlineData(0x200L, 0x3L, "jean", true)]       // DES seul
    [InlineData(0x200L, 0x1CL, "jean", false)]     // RC4 + AES
    [InlineData(0x200200L, 0x18L, "jean", true)]   // USE_DES_KEY_ONLY
    [InlineData(0x200200L, 0x4L, "PC01$", false)]  // comptes ordinateurs exclus
    public void Detection_des_comptes_limites_a_RC4_ou_DES(long uac, long? types, string sam, bool attendu)
        => Assert.Equal(attendu, Regles.EstKerberosFaible(uac, types, sam));

    // ---------- Usage

    [Theory]
    [InlineData(false, 0, 90, 180, true, "Desactive")]
    [InlineData(true, 90, 90, 180, true, "Actif")]
    [InlineData(true, 91, 90, 180, true, "Inactif")]
    [InlineData(true, 181, 90, 180, true, "Obsolete")]
    [InlineData(true, 9999, 90, 180, true, "Jamais utilise")]
    [InlineData(true, 9999, 90, 180, false, "Obsolete")]
    [InlineData(true, 1000, 0, 0, true, "Actif")]  // seuils a 0 : controle desactive
    public void Usage_selon_les_seuils(bool actif, int jours, int inactif, int obsolete, bool distinguerJamais, string attendu)
        => Assert.Equal(attendu, Regles.Usage(actif, jours, inactif, obsolete, distinguerJamais));
}
