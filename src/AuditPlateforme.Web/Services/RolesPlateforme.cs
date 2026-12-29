namespace AuditPlateforme.Web.Services;

/// <summary>Les deux roles de la plateforme, portes par les roles d'application Entra ID.</summary>
public static class RolesPlateforme
{
    /// <summary>Claim interne pose a la connexion (apres controle du jeton Microsoft).</summary>
    public const string Claim = "ap_role";
    public const string Lecteur = "Lecteur";
    public const string Administrateur = "Administrateur";
    /// <summary>Valeurs des roles d'application dans Entra (claim "roles" du jeton).</summary>
    public const string ValeurLecteur = "AuditPlateforme.Lecteur";
    public const string ValeurAdministrateur = "AuditPlateforme.Administrateur";
    public const string PolitiqueAdministrateur = "Administrateur";
}
