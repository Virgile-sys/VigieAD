"""Construit le script d'installation autonome Installer-VigieAD.ps1 et le zip de livraison.

Usage : python3 generer-installateur.py <version> <dossier publish> <dossier cache nupkg> <dossier de sortie>
Le code de VigieAD est embarque en base64 (empreinte SHA-256 verifiee a l'installation) ; les bibliotheques tierces
sont copiees dans Bibliotheques\\ a cote du script, chacune verifiee par son empreinte (dependances.json).
Dates fixes dans les zip : deux generations a partir du meme dossier publish donnent des fichiers identiques.
"""
import base64, hashlib, io, json, os, sys, zipfile

ici = os.path.dirname(os.path.abspath(__file__))
version, pub, cache, sortie = sys.argv[1:5]
DATE = (2026, 1, 1, 0, 0, 0)

def ajouter(z, nom, data):
    zi = zipfile.ZipInfo(nom, DATE); zi.compress_type = zipfile.ZIP_DEFLATED; zi.external_attr = 0o644 << 16
    z.writestr(zi, data, compresslevel=9)

deps = json.load(open(os.path.join(ici, 'dependances.json')))
dlls = {x['Destination'] for x in deps}
installeur = open(os.path.join(ici, 'Installer-Plateforme.ps1'), 'rb').read().decode('ascii').replace('\r\n', '\n')
assert "\n'@" not in installeur

buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w') as z:
    for racine, _, fichiers in sorted(os.walk(pub)):
        for f in sorted(fichiers):
            rel = os.path.relpath(os.path.join(racine, f), pub).replace(os.sep, '/')
            if rel in dlls or f.endswith(('.pdb', '.br', '.gz')) or rel.startswith(('runtimes/linux', 'runtimes/osx', 'runtimes/unix')):
                continue
            ajouter(z, rel, open(os.path.join(racine, f), 'rb').read())
paquet = buf.getvalue()
b64 = base64.b64encode(paquet).decode()
lignes = '\n'.join(b64[i:i + 100] for i in range(0, len(b64), 100))
deps_ps = '\n'.join(f"    @{{ Id = '{x['Id']}'; Version = '{x['Version']}'; Entree = '{x['Entree']}'; Destination = '{x['Destination']}'; "
                    f"Sha256Nupkg = '{x['Sha256Nupkg']}'; Sha256Dll = '{x['Sha256Dll']}' }}" for x in deps)
modele = open(os.path.join(ici, 'modele-installateur.ps1'), encoding='utf-8').read()
script = (modele.replace('__VERSION__', version).replace('__SHA__', hashlib.sha256(paquet).hexdigest().upper())
          .replace('__DEPS__', deps_ps).replace('__INSTALLEUR__', installeur).replace('__PAQUET__', lignes))
script_octets = script.replace('\n', '\r\n').encode('ascii')

os.makedirs(sortie, exist_ok=True)
zip_sortie = os.path.join(sortie, f'Installer-VigieAD-v{version}.zip')
with zipfile.ZipFile(zip_sortie, 'w') as z:
    ajouter(z, 'Installer-VigieAD.ps1', script_octets)
    for x in sorted(deps, key=lambda x: x['Destination']):
        nupkg = os.path.join(cache, f"{x['Id'].lower()}.{x['Version']}.nupkg")
        assert hashlib.sha256(open(nupkg, 'rb').read()).hexdigest().upper() == x['Sha256Nupkg'], nupkg
        dll = zipfile.ZipFile(nupkg).read(x['Entree'])
        assert hashlib.sha256(dll).hexdigest().upper() == x['Sha256Dll'], x['Entree']
        ajouter(z, 'Bibliotheques/' + x['Destination'], dll)
    for extra in ('LICENSE', 'THIRD-PARTY-NOTICES.txt'):
        chemin = os.path.join(ici, '..', extra)
        if os.path.exists(chemin):
            ajouter(z, extra, open(chemin, 'rb').read())
print(zip_sortie, hashlib.sha256(open(zip_sortie, 'rb').read()).hexdigest().upper())
