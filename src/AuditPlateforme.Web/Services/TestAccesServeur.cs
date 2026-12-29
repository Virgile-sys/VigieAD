using System.Security.AccessControl;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services.Audit;

namespace AuditPlateforme.Web.Services;

/// <summary>Verifie que le compte d'un serveur de fichiers peut lister chaque chemin et en lire les permissions.</summary>
public sealed class TestAccesServeur
{
    private readonly ProtecteurSecrets _secrets;
    private readonly ILogger<TestAccesServeur> _log;
    public TestAccesServeur(ProtecteurSecrets secrets, ILogger<TestAccesServeur> log) { _secrets = secrets; _log = log; }

    public Task<TestAccesAD.Resultat> TesterAsync(ServeurFichiers s, CompteService compte) => Task.Run(() => Tester(s, compte));

    private TestAccesAD.Resultat Tester(ServeurFichiers s, CompteService compte)
        => OperatingSystem.IsWindows() ? TesterWindows(s, compte) : new(false, "Test disponible uniquement sur un serveur Windows.");

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private TestAccesAD.Resultat TesterWindows(ServeurFichiers s, CompteService compte)
    {
        var mdp = _secrets.Lire(compte.MotDePasseProtege);
        if (mdp is null) return new(false, $"Le compte « {compte.Libelle} » n'a pas de mot de passe enregistré.");
        try
        {
            return CollecteNTFS.AvecIdentifiants(Annuaire.Identifiants(compte, mdp), () =>
            {
                foreach (var c in s.Chemins)
                {
                    var d = new DirectoryInfo(c);
                    if (!d.Exists) return new TestAccesAD.Resultat(false, $"Chemin introuvable ou refusé : « {c} ».");
                    try
                    {
                        _ = d.EnumerateDirectories().FirstOrDefault();
                        _ = d.GetAccessControl(AccessControlSections.Access);
                    }
                    catch (UnauthorizedAccessException) { return new(false, $"Le compte peut voir « {c} » mais pas en lire le contenu ou les permissions."); }
                }
                return new TestAccesAD.Resultat(true, $"Accès vérifié : {s.Chemins.Count} chemin(s) lisible(s), permissions lisibles.");
            });
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            _log.LogWarning(Traducteur.Log("Test d'acces serveur {Serveur} : {Code}"), s.Nom, e.NativeErrorCode);
            return new(false, e.NativeErrorCode == 1326 ? "Identifiant ou mot de passe refusé." : e.Message);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new(false, "Accès refusé : " + e.Message);
        }
    }
}
