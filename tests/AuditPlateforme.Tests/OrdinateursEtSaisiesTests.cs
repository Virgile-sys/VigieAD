using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services;
using AuditPlateforme.Web.Services.Audit;

namespace AuditPlateforme.Tests;

/// <summary>Score des ordinateurs et reconnaissance des systemes, avec les regles par defaut.</summary>
public class ReglesOrdinateursTests
{
    private static readonly Dictionary<string, RegleSysteme> Regle = CatalogueSystemes.Effectives(new Parametres());

    private static Regles.Evaluation Evaluer(string os, bool cleBitLocker = true, string usage = "Actif", bool actif = true, int jours = 0, int seuil = 0)
        => Regles.EvaluerOrdinateur(actif, usage, cleBitLocker, Regle[CatalogueSystemes.Famille(os)],
            Regle[CatalogueSystemes.EstServeur(os) ? CatalogueSystemes.ServeurSansBitlocker : CatalogueSystemes.PosteSansBitlocker], jours, seuil);

    [Theory]
    [InlineData("Windows 11 Pro", true, "Actif", 0, Criticites.Faible)]
    [InlineData("Windows 11 Pro", false, "Actif", 70, Criticites.Critique)]
    [InlineData("Windows 11 Pro", true, "Inactif", 20, Criticites.Moyen)]
    [InlineData("Windows 11 Pro", true, "Obsolete", 40, Criticites.Moyen)]
    [InlineData("Windows 10 Pro", true, "Actif", 30, Criticites.Eleve)]         // criticite minimale de la famille
    [InlineData("Windows 10 Pro", false, "Actif", 100, Criticites.Critique)]
    [InlineData("Windows Server 2022 Standard", false, "Actif", 0, Criticites.Faible)]  // BitLocker non exige sur les serveurs
    [InlineData("Windows Server 2008 R2 Standard", true, "Obsolete", 70, Criticites.Critique)]
    public void Score_et_criticite_par_defaut(string os, bool cle, string usage, int score, string criticite)
    {
        var e = Evaluer(os, cle, usage);
        Assert.Equal(score, e.Score);
        Assert.Equal(criticite, e.Criticite);
    }

    [Fact]
    public void Un_ordinateur_desactive_n_est_pas_une_anomalie()
        => Assert.Equal(Criticites.Info, Evaluer("Windows 7 Professionnel", cleBitLocker: false, actif: false).Criticite);

    [Theory]
    [InlineData(179, Criticites.Faible)]
    [InlineData(180, Criticites.Critique)]
    public void Seuil_critique_d_inactivite(int jours, string criticite)
        => Assert.Equal(criticite, Evaluer("Windows 11 Pro", jours: jours, seuil: 180).Criticite);

    [Theory]
    [InlineData("Windows 11 Entreprise", "W11")]
    [InlineData("Windows 10 Pro", "W10")]
    [InlineData("Windows 8.1 Professionnel", "W8")]
    [InlineData("Windows 7 Professionnel", "W7")]
    [InlineData("Windows XP Professional", "W7")]
    [InlineData("Windows Server 2025 Datacenter", "S2025")]
    [InlineData("Windows Server 2016 Standard", "S2016")]
    [InlineData("Windows Server 2012 R2 Standard", "S2012")]
    [InlineData("Windows Server 2008 R2 Standard", "S2012")]
    [InlineData("Windows Server Datacenter", "SAUTRE")]
    [InlineData("Ubuntu", "PAUTRE")]
    [InlineData("", "PAUTRE")]
    [InlineData(null, "PAUTRE")]
    public void Famille_d_apres_le_nom_du_systeme(string? os, string famille)
        => Assert.Equal(famille, CatalogueSystemes.Famille(os));

    [Fact]
    public void Une_regle_enregistree_hors_limites_est_corrigee()
    {
        var p = new Parametres();
        p.ReglesOrdinateurs.Add(new RegleSysteme { Cle = "W10", Points = 500, CriticiteMin = "INCONNUE" });
        var r = CatalogueSystemes.Effectives(p)["W10"];
        Assert.Equal(100, r.Points);
        Assert.Equal("", r.CriticiteMin);
    }
}

/// <summary>Validation des saisies (liste blanche) et unites d'organisation.</summary>
public class SaisiesTests
{
    [Theory]
    [InlineData("dc01.contoso.local", true)]
    [InlineData("dc01", false)]
    [InlineData("-dc01.contoso.local", false)]
    [InlineData("dc01..local", false)]
    [InlineData("dc01.contoso.local; whoami", false)]
    [InlineData(null, false)]
    public void Nom_DNS_complet(string? v, bool attendu) => Assert.Equal(attendu, Valider.Fqdn(v));

    [Theory]
    [InlineData(@"CONTOSO\svc-audit", true)]
    [InlineData("svc-audit@contoso.local", true)]
    [InlineData("svc-audit", false)]
    [InlineData("CONTOSO\\svc'audit", false)]
    public void Compte(string v, bool attendu) => Assert.Equal(attendu, Valider.Compte(v));

    [Theory]
    [InlineData(@"\\srv-files01\Partage\Compta", true)]
    [InlineData(@"D:\Donnees", true)]
    [InlineData("Partage", false)]
    [InlineData(@"D:\Donnees|calc", false)]
    public void Chemin(string v, bool attendu) => Assert.Equal(attendu, Valider.Chemin(v));

    [Theory]
    [InlineData("02:00", true)]
    [InlineData("23:59", true)]
    [InlineData("24:00", false)]
    [InlineData("2:00", false)]
    public void Heure(string v, bool attendu) => Assert.Equal(attendu, Valider.Heure(v));

    [Fact]
    public void Une_liste_est_decoupee_sans_doublon()
        => Assert.Equal(new[] { "a", "b", "c" }, Valider.Liste("a; b\r\nA, c"));

    [Theory]
    [InlineData(" ou = Admins , dc=contoso , dc=local ", "OU=Admins,DC=contoso,DC=local")]
    [InlineData("DC=contoso,DC=local", null)]            // domaine seul
    [InlineData("OU=Admins", null)]                      // sans domaine
    [InlineData("DC=contoso,OU=Admins,DC=local", null)]  // DC au milieu
    [InlineData("UID=x,DC=contoso,DC=local", null)]
    [InlineData("", null)]
    public void Normalisation_d_une_OU(string saisie, string? attendu)
        => Assert.Equal(attendu, ClassementComptes.Normaliser(saisie));

    [Fact]
    public void L_OU_la_plus_precise_l_emporte()
    {
        var p = new Parametres();
        p.OusAdministrateurs.Add("OU=Admins,DC=contoso,DC=local");
        p.OusServices.Add("OU=Services,OU=Admins,DC=contoso,DC=local");
        var c = new ClassementComptes(p);
        Assert.Equal(ClassementComptes.Administrateur, c.Type("OU=N1,OU=Admins,DC=contoso,DC=local"));
        Assert.Equal(ClassementComptes.Service, c.Type("OU=SQL,OU=Services,OU=Admins,DC=contoso,DC=local"));
        Assert.Equal("", c.Type("OU=Paris,DC=contoso,DC=local"));
    }
}
