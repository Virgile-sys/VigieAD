import json,hashlib,zipfile,io,os,base64,sys
version=sys.argv[1]
pub=sys.argv[2] if len(sys.argv)>2 else '/mnt/project-files/plateforme/app/publish/Site/'
installer=open('/mnt/project-files/plateforme/app/deploy/Installer-Plateforme.ps1','rb').read().decode('ascii').replace('\r\n','\n')
assert "\n'@" not in installer
deps=json.load(open('/tmp/nupkg/deps.json'))
depdlls={x['Destination'] for x in deps}
buf=io.BytesIO()
with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for r,_,fs in os.walk(pub):
        for f in sorted(fs):
            rel=os.path.relpath(os.path.join(r,f),pub)
            if rel in depdlls or f.endswith(('.pdb','.br','.gz')): continue
            z.write(os.path.join(r,f),rel.replace('/','\\') if False else rel)
data=buf.getvalue()
b64=base64.b64encode(data).decode()
lines='\n'.join(b64[i:i+100] for i in range(0,len(b64),100))
sha=hashlib.sha256(data).hexdigest().upper()
deps_ps='\n'.join(f"    @{{ Id = '{x['Id']}'; Version = '{x['Version']}'; Entree = '{x['Entree']}'; Destination = '{x['Destination']}'; Sha256Nupkg = '{x['Sha256Nupkg']}'; Sha256Dll = '{x['Sha256Dll']}' }}" for x in deps)
tpl=open('/tmp/work/modele.ps1').read()
out=tpl.replace('__VERSION__',version).replace('__SHA__',sha).replace('__DEPS__',deps_ps).replace('__INSTALLEUR__',installer).replace('__PAQUET__',lines)
open(f'/mnt/project-files/plateforme/app/Installer-AuditPlateforme-v{version}.ps1','wb').write(out.replace('\n','\r\n').encode('ascii'))
print(len(data), len(out))
