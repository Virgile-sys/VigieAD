import json,hashlib,os,subprocess,sys,zipfile
pub=sys.argv[1]
d=json.load(open(os.path.join(pub,'AuditPlateforme.Web.deps.json')))
t=list(d['targets'].values())[0]
out=[]
for k,v in t.items():
    if d['libraries'][k]['type']!='package': continue
    pid,ver=k.split('/')
    assets=[(a,os.path.basename(a)) for a in v.get('runtime',{})]
    assets+=[(a,a) for a,i in v.get('runtimeTargets',{}).items() if i.get('rid')=='win' and a.endswith('.dll')]
    if not assets: continue
    lid=pid.lower(); f=f'/tmp/nupkg/cache/{lid}.{ver}.nupkg'
    if not os.path.exists(f):
        subprocess.run(['curl','-sSfL','-o',f,f'https://api.nuget.org/v3-flatcontainer/{lid}/{ver}/{lid}.{ver}.nupkg'],check=True)
    raw=open(f,'rb').read(); hn=hashlib.sha256(raw).hexdigest().upper()
    z=zipfile.ZipFile(f)
    for a,dest in assets:
        b=z.read(a); hd=hashlib.sha256(b).hexdigest().upper()
        same=open(os.path.join(pub,dest),'rb').read()==b
        out.append(dict(Id=pid,Version=ver,Entree=a,Destination=dest,Sha256Nupkg=hn,Sha256Dll=hd,Identique=same))
        print(pid,ver,dest,'identique' if same else 'DIFFERENT')
json.dump(out,open('/tmp/nupkg/deps.json','w'),indent=1)
