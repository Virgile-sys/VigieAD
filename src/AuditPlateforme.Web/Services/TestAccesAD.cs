using System.DirectoryServices.Protocols;
using System.Net;
using AuditPlateforme.Web.Data;
using AuditPlateforme.Web.Services.Audit;

namespace AuditPlateforme.Web.Services;

/// <summary>
/// Verifie qu'un compte peut lire un domaine AD : connexion LDAP authentifiee (Kerberos/NTLM, signee et chiffree,
/// jamais de mot de passe en clair), controle que le controleur sert bien le domaine attendu, puis lecture d'un compte.
/// Le site n'utilise ici que les identifiants saisis, jamais ses propres droits.
/// </summary>
public sealed class TestAccesAD
{
    private readonly ProtecteurSecrets _secrets;
    private readonly ILogger<TestAccesAD> _log;
    public TestAccesAD(ProtecteurSecrets secrets, ILogger<TestAccesAD> log) { _secrets = secrets; _log = log; }

    public sealed record Resultat(bool Reussi, string Message, string? AvertissementNtlm = null);

    public Task<Resultat> TesterAsync(DomaineAD domaine, CompteService compte)
        => Task.Run(() => Tester(domaine, compte));

    private Resultat Tester(DomaineAD domaine, CompteService compte)
    {
        if (!OperatingSystem.IsWindows())
            return new Resultat(false, "Test disponible uniquement sur un serveur Windows.");
        var mdp = _secrets.Lire(compte.MotDePasseProtege);
        if (mdp is null) return new Resultat(false, $"Le compte « {compte.Libelle} » n'a pas de mot de passe enregistré.");

        var cred = Annuaire.Identifiants(compte, mdp);
        var hote = Annuaire.NomControleur(domaine);
        // 1) DNS puis port 389 : message precis avant toute tentative LDAP.
        var (erreurReseau, kerberos) = Annuaire.Diagnostiquer(hote);
        if (erreurReseau is not null) return new Resultat(false, erreurReseau);
        var noteKerberos = kerberos ? "" : $" Le port TCP 88 (Kerberos) de « {hote} » ne répond pas : ouvrez-le aussi.";
        try
        {
            // 2) Authentification et session chiffree.
            using var cx = Annuaire.Ouvrir(hote, cred, TimeSpan.FromSeconds(15));

            // Le controleur sert-il bien ce domaine ?
            var racine = (SearchResponse)cx.SendRequest(new SearchRequest("", "(objectClass=*)", SearchScope.Base, "defaultNamingContext", "dnsHostName"));
            var nc = racine.Entries.Count > 0 ? racine.Entries[0].Attributes["defaultNamingContext"]?[0]?.ToString() : null;
            var attendu = string.Join(",", domaine.Nom.Split('.').Select(p => "DC=" + p));
            if (nc is null || !nc.Equals(attendu, StringComparison.OrdinalIgnoreCase))
                return new Resultat(false, $"Le contrôleur « {hote} » sert le domaine « {nc ?? "inconnu"} » et non « {attendu} ».");

            // Lecture effective d'un objet utilisateur et d'un objet ordinateur.
            int Compter(string filtre)
            {
                var req = new SearchRequest(nc, filtre, SearchScope.Subtree, "sAMAccountName") { SizeLimit = 1 };
                try { return ((SearchResponse)cx.SendRequest(req)).Entries.Count; }
                catch (DirectoryOperationException e) when (e.Response?.ResultCode == ResultCode.SizeLimitExceeded) { return 1; }
            }
            var utilisateurs = Compter("(&(objectCategory=person)(objectClass=user)(sAMAccountType=805306368))");
            var ordinateurs = Compter("(objectCategory=computer)");
            if (utilisateurs == 0)
                return new Resultat(false, "Connexion réussie, mais aucun compte utilisateur n'est lisible : vérifiez les droits de lecture du compte.");

            var ntlm = VerifierKerberos(hote, cred, domaine.Nom);
            return new Resultat(true, ordinateurs > 0 ? $"Accès vérifié : connexion chiffrée à « {hote} », lecture des utilisateurs et des ordinateurs possible." + noteKerberos : $"Accès vérifié : connexion chiffrée à « {hote} », lecture des utilisateurs possible." + noteKerberos, ntlm);
        }
        catch (LdapException e)
        {
            _log.LogWarning(Traducteur.Log("Test d'acces AD {Domaine} : {Code} {Message}"), domaine.Nom, e.ErrorCode, e.Message);
            return new Resultat(false, e.ErrorCode switch
            {
                49 => $"Authentification : identifiant ou mot de passe refusé par « {hote} » (compte verrouillé, mot de passe expiré, ou compte non reconnu par ce domaine : vérifiez la relation d'approbation).",
                81 or 82 or 91 => $"Authentification : le port 389 de « {hote} » répond, mais la session LDAP chiffrée n'a pas pu s'établir (Kerberos/NTLM). Causes probables : port 88 fermé, relation d'approbation non utilisable par ce compte, ou horloges décalées.{noteKerberos}",
                85 => $"Délai dépassé en dialoguant avec « {hote} ».{noteKerberos}",
                _ => $"Erreur LDAP {e.ErrorCode} : « {e.Message} ».{noteKerberos}",
            });
        }
        catch (DirectoryOperationException e)
        {
            return new Resultat(false, "Lecture de l'annuaire refusée : " + e.Message);
        }
        catch (Exception e) when (e is DirectoryException or InvalidOperationException or PlatformNotSupportedException)
        {
            _log.LogWarning(e, Traducteur.Log("Test d'acces AD {Domaine}"), domaine.Nom);
            return new Resultat(false, "Test impossible : " + e.Message);
        }
    }

    public const string MessageNtlm = "Connexion en NTLM uniquement : Kerberos a échoué (contrôleur appelé par IP ou par un nom court, horloge décalée de plus de 5 minutes, SPN du contrôleur absent ou approbation manquante). NTLM sera désactivé dans une future version de Windows : corrigez la cause pour que VigieAD continue à lire ce domaine.";

    /// <summary>
    /// Negotiate a reussi : le meme acces fonctionne-t-il en Kerberos strict, sur le nom complet du controleur ?
    /// Sinon la plateforme ne tient que par NTLM. Renvoie l'avertissement (avec le code d'erreur) ou null.
    /// </summary>
    private string? VerifierKerberos(string hote, NetworkCredential cred, string domaine)
    {
        if (IPAddress.TryParse(hote, out _))
            return MessageNtlm + " Détail : le contrôleur est désigné par une adresse IP, Kerberos exige son nom DNS complet.";
        try
        {
            using var k = new LdapConnection(new LdapDirectoryIdentifier(hote, 389), cred, AuthType.Kerberos);
            k.SessionOptions.ProtocolVersion = 3;
            k.SessionOptions.Signing = true;
            k.SessionOptions.Sealing = true;
            k.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            k.Timeout = TimeSpan.FromSeconds(15);
            k.Bind();
            return null;
        }
        catch (LdapException e)
        {
            _log.LogWarning(Traducteur.Log("Kerberos refuse pour {Domaine} ({Hote}) : {Code} {Message} {Serveur}"), domaine, hote, e.ErrorCode, e.Message, e.ServerErrorMessage);
            var detail = string.IsNullOrWhiteSpace(e.ServerErrorMessage) ? e.Message : e.ServerErrorMessage.Trim();
            return MessageNtlm + $" Code LDAP {e.ErrorCode} : « {detail} ».";
        }
        catch (Exception e) when (e is DirectoryException or InvalidOperationException)
        {
            return MessageNtlm + $" Détail : « {e.Message} ».";
        }
    }
}
