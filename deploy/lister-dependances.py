"""Liste les bibliotheques NuGet redistribuees avec VigieAD et leurs empreintes SHA-256.

Usage : python3 lister-dependances.py <dossier publish> [dossier cache nupkg] [fichier json de sortie]
Telecharge chaque paquet depuis api.nuget.org (une fois, dans le cache), verifie que la DLL publiee est identique
a celle du paquet officiel et ecrit dependances.json (lu par generer-installateur.py).
"""
import hashlib, json, os, subprocess, sys, zipfile

pub = sys.argv[1]
cache = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cache-nupkg')
sortie = sys.argv[3] if len(sys.argv) > 3 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dependances.json')
os.makedirs(cache, exist_ok=True)
d = json.load(open(os.path.join(pub, 'AuditPlateforme.Web.deps.json')))
cible = list(d['targets'].values())[0]
liste, ecarts = [], 0
for k, v in cible.items():
    if d['libraries'][k]['type'] != 'package':
        continue
    pid, ver = k.split('/')
    elements = [(a, os.path.basename(a)) for a in v.get('runtime', {})]
    elements += [(a, a) for a, i in v.get('runtimeTargets', {}).items() if i.get('rid') == 'win' and a.endswith('.dll')]
    if not elements:
        continue
    lid = pid.lower()
    f = os.path.join(cache, f'{lid}.{ver}.nupkg')
    if not os.path.exists(f):
        subprocess.run(['curl', '-sSfL', '-o', f, f'https://api.nuget.org/v3-flatcontainer/{lid}/{ver}/{lid}.{ver}.nupkg'], check=True)
    brut = open(f, 'rb').read()
    z = zipfile.ZipFile(f)
    for entree, dest in elements:
        b = z.read(entree)
        identique = open(os.path.join(pub, dest), 'rb').read() == b
        ecarts += not identique
        liste.append(dict(Id=pid, Version=ver, Entree=entree, Destination=dest,
                          Sha256Nupkg=hashlib.sha256(brut).hexdigest().upper(), Sha256Dll=hashlib.sha256(b).hexdigest().upper()))
        print(pid, ver, dest, 'identique' if identique else 'DIFFERENT')
json.dump(liste, open(sortie, 'w'), indent=1)
sys.exit(1 if ecarts else 0)
