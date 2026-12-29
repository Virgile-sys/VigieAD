# Construire le paquet d'installation

Prérequis : SDK .NET 10, Python 3, curl.

```bash
cd src/AuditPlateforme.Web
dotnet publish -c Release -o ../../publish -p:DebugType=none -p:Deterministic=true -p:ContinuousIntegrationBuild=true \
  -p:IncludeSourceRevisionInInformationalVersion=false "-p:PathMap=$(pwd)=/_/"
cd ../../deploy
python3 lister-dependances.py ../publish            # télécharge les paquets NuGet, vérifie les DLL, écrit dependances.json
python3 generer-installateur.py 2.0.0 ../publish cache-nupkg ../release
```

`release/Installer-VigieAD-v2.0.0.zip` contient `Installer-VigieAD.ps1` (code de VigieAD embarqué, empreinte SHA-256 vérifiée),
`Bibliotheques/` (DLL tierces, chacune vérifiée par son empreinte), `LICENSE` et `THIRD-PARTY-NOTICES.txt`.
`Installer-Plateforme.ps1` est le script d'installation IIS que l'installateur dépose et lance.
