import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
from proof import build_proof, runtime
import resources
import subprocess as sp
import sys
import tarfile
from policy import require, refused

products=('ui','previous')
arches=('amd64','arm64')
run=os.environ['RUN_ID']
tree=os.environ['TREE']
rev=os.environ['REV']
version=Path('VERSION').read_text().strip()
versions={'ui':version}
marker=b'S40_PRIVATE_'+run.encode()


def sha(data):
    require(marker not in data,'canary leak')
    return 'sha256:'+hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def save(path,data):
    path.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')


def tag(p,a):
    return f's40-{run}-{p}:{a}'


# The package ships two explicit choices. "install" refuses every bundled
# issuer and never references the vendor image. "install-ca" allows the pinned
# official Step CA image with the same isolation checks.
INSTALLERS=(('install','ui',False),('fixture','previous',False),('install-ca','ui',True))

BASE_FILES=('VERSION','example.env','setup.sh','setup.bat','docker-compose.yml',
            'docker-compose.https.yml','docker-compose.provisioner.example.yml',
            'scripts/preflight.py','scripts/switch-ui.py','scripts/configure.py',
            'scripts/init-tls.sh','scripts/check-return.py','docs/START-PL.md','docs/distribution.md','docs/migration.md','docs/operations.md','docs/signing-operations.md')

CA_FILES=('docker-compose.ca.yml','scripts/init-step-ca.sh','scripts/issuer.json')


def install(root,a,records):
    for folder,app,ca in INSTALLERS:
        write_installer(root/folder,a,records,app,ca)


def write_installer(dest,a,records,app,ca=False):
    dest.mkdir()
    files=BASE_FILES+(CA_FILES if ca else ())
    for f in files:
        dst=dest/f
        dst.parent.mkdir(exist_ok=True)
        s=Path(f).read_text()
        if not ca:
            s=s.replace("EXTERNAL_ONLY = False","EXTERNAL_ONLY = True")
            if f=="example.env":
                s="".join(line for line in s.splitlines(True) if "BUNDLED_CA_" not in line and "Bundled CA" not in line)
                s=s.replace(" (unused with --with-ca)","")
            if f in ("setup.sh","setup.bat"):
                s=s.replace("[--with-ca] ","").replace("--with-ca) bundled=true ;;","--with-ca) echo 'Bundled issuer blocked.' >&2; exit 1 ;;")
                s=s.replace('(set "bundled=1"& goto next)','(echo Bundled issuer blocked. 1>&2 & exit /b 1)')
        for p,original in [(app,'step-ui:local')]:
            s=s.replace(original,tag(p,a))
        if f=='scripts/preflight.py':
            mapping={}
            mapping['ui']=[tag(app,a),records[app]['config']]
            s=s.replace('PACKAGED = None','PACKAGED = '+repr(mapping))
        dst.write_text(s)
    save(dest/'images.json',dict(images=mapping,run=run,compat=dict(
        arch=a,version=version,external=not ca,schema=400)))
    pin=hashlib.sha256((dest/'images.json').read_bytes()).hexdigest()
    script=dest/'scripts/preflight.py'
    script.write_text(script.read_text().replace('PACKAGED_HASH = None','PACKAGED_HASH = '+repr(pin)))
    # Authenticate every delivered Compose file, script and the data that
    # identifies the expected image. The verifier itself is covered by the
    # signed package inventory.
    manifest={f:hashlib.sha256((dest/f).read_bytes()).hexdigest() for f in files if f!='scripts/preflight.py'}
    save(dest/'files.json',dict(files=manifest,run=run,external=not ca))
    pin2=hashlib.sha256((dest/'files.json').read_bytes()).hexdigest()
    script.write_text(script.read_text().replace('FILES_HASH = None','FILES_HASH = '+repr(pin2)))


def inspect(root,p,a,pulled=False):
    path=root/(p+'.tar')
    record=dict(product=p,arch=a,run=run,tree=tree,revision=rev,recipe='scripts/distribution/build')
    meta={}
    footer=False
    with tarfile.open(path) as t:
        require(len(t.getnames())==len(set(t.getnames())) and all((f.isfile() or f.isdir()) and
                not f.name.startswith('/') and '..' not in Path(f.name).parts for f in t),p+' archive paths')
        if 'index.json' in t.getnames():
            item,=json.load(t.extractfile('index.json'))['manifests']
            require(item['annotations']['io.containerd.image.name']=='docker.io/library/'+tag(p,a),p+' OCI tag')
            require(item['digest']==read(root/(p+'.build.json'))['containerimage.digest'],p+' build manifest')
        row,=json.load(t.extractfile('manifest.json'))
        cfg=t.extractfile(row['Config']).read()
        c=json.loads(cfg)
        labels=c['config']['Labels']
        require(c['os']=='linux' and c['architecture']==a,p+' platform')
        require(labels['io.step-ui.tree']==tree and labels['io.step-ui.run']==run,p+' run/tree')
        record.update(config=sha(cfg),labels=labels,files={})
        if p=='previous':
            require(labels['io.step-ui.fixture']=='previous','fixture')
        if p in versions:
            for k,v in dict(version=versions[p],revision=rev,source='https://github.com/marcin-kruszynski/step-ui').items():
                require(labels['org.opencontainers.image.'+k]==v,p+' '+k)
        if pulled:
            manifest=read(root/(p+'.manifest'))
            require(manifest['config']['digest']==sha(cfg),p+' config')
        for i,(name,digest) in enumerate(zip(row['Layers'],c['rootfs']['diff_ids'],strict=True)):
            data=t.extractfile(name).read()
            if pulled:
                require(sha(data)==manifest['layers'][i]['digest'],p+' layer')
            if data.startswith(b'\x1f\x8b'):
                data=gzip.decompress(data)
            require(sha(data)==digest,p+' diff_id')
            with tarfile.open(fileobj=io.BytesIO(data)) as layer:
                for f in layer:
                    if f.isfile() and f.name.startswith('app/web/') and f.name.endswith('.js'):
                        chunk=layer.extractfile(f).read()
                        expected=(tree+('-previous' if p=='previous' else '')).encode()
                        if b'"footer"' in chunk and version.encode() in chunk and expected in chunk:
                            footer=True
                    if f.isfile() and f.name in ('runtime.packages','runtime.files'):
                        meta[f.name]=layer.extractfile(f).read().decode()
                    if f.isfile() and f.name.split('/')[-1] in ('ld-linux-x86-64.so.2','ld-linux-aarch64.so.1','step','step-ca','openssl','main','libcrypto.so.4','libssl.so.4','libc.so.6'):
                        record['files'][f.name]=sha(layer.extractfile(f).read())
        if pulled:
            # Only change the Docker transport tag. Preserve config and every layer byte.
            row['RepoTags']=[tag(p,a)]
            with tarfile.open(path.with_suffix('.new'),'w') as dst:
                for f in t.getmembers():
                    if f.name=='manifest.json':
                        b=json.dumps([row]).encode()
                        f.size=len(b)
                        dst.addfile(f,io.BytesIO(b))
                    else:
                        dst.addfile(f,t.extractfile(f) if f.isfile() else None)
        else:
            require(row['RepoTags']==[tag(p,a)],p+' unexpected tag')
    if pulled:
        path.with_suffix('.new').replace(path)
    if p in ('ui','previous'):
        runtime(record,meta,a)
    if p in ('ui','previous'):
        require(footer,'compiled footer version/tree')
        record['footer']=version
    build_proof(root,p,a,record)
    return record


def check_index(index,root,p):
    require(len(index['manifests'])==2,p+' missing platform')
    for a,m in zip(arches,index['manifests']):
        require(m['platform']['architecture']==a and m['platform']['os']=='linux' and
                m['digest']==sha((root/a/(p+'.manifest')).read_bytes()),p+' platform digest')


def check_record(actual,expected):
    require(actual==expected,'provenance mismatch')


def process(root,a,mode):
    records={}
    for p in products:
        path=root/(p+'.provenance.json')
        record=inspect(root,p,a,mode=='pull' and p in versions)
        records[p]=record
        if mode=='prepare':
            save(path,record)
        else:
            check_record(record,read(path))
        print(mode,p,a,record['config'],flush=True)


    require(records['ui']['config']!=records['previous']['config'],'same image')
    if mode=='prepare':
        install(root,a,records)
    else:
        check_install(root,a,records)


def check_install(root,a,records):
    with tempfile.TemporaryDirectory() as tmp:
        install(Path(tmp),a,records)
        for folder,_,_ in INSTALLERS:
            check_folder(Path(tmp)/folder,root/folder)


def check_folder(expected,dest):
    require(dest.is_dir() and not dest.is_symlink(),'installer type')
    for path in expected.rglob('*'):
        rel=path.relative_to(expected)
        actual=dest/rel
        require(not actual.is_symlink() and (actual.is_dir() if path.is_dir() else
                actual.is_file() and actual.read_bytes()==path.read_bytes()),'installer mismatch '+str(rel))
    require({f.relative_to(dest) for f in dest.rglob('*')}==
            {f.relative_to(expected) for f in expected.rglob('*')},'extra installer file')


def images(root,a,load):
    if not load:
        return resources.cleanup()
    for p in products:
        ref=tag(p,a)
        info=read(root/(p+'.provenance.json'))
        journal=Path(os.environ['HOME'])/(ref+'.iid')
        def current():
            return sp.check_output(['docker','image','ls','--no-trunc','-q',ref],text=True).strip()
        if load:
            require(not current(),'occupied '+ref)
            with tarfile.open(root/(p+'.tar')) as t:
                row,=json.load(t.extractfile('manifest.json'))
                cfg=json.load(t.extractfile(row['Config']))
            with (Path.home()/(ref+'.intent')).open('x') as out:
                json.dump(dict(labels=info['labels'],layers=cfg['rootfs']['diff_ids']),out)
            sp.run(['docker','load','-i',root/(p+'.tar')],check=True,timeout=180)
            image,=json.loads(sp.check_output(['docker','inspect','--type=image',ref]))
            require(image['Config']['Labels']==info['labels'] and image['RootFS']['Layers']==cfg['rootfs']['diff_ids']
                    and image['Architecture']==a,'loaded '+ref)
            journal.write_text(image['Id'])
if __name__=='__main__':
    mode,folder,a=sys.argv[1:]
    root=Path(folder)
    if mode in ('load','clean'):
        images(root,a,mode=='load')
    elif mode=='control':
        save(root/'ui.provenance.json',inspect(root,'ui',a))
    elif mode=='index':
        for p in versions:
            index=read(root/(p+'.index'))
            check_index(index,root,p)
            refused(check_index,index|dict(manifests=index['manifests'][:1]),root,p)
            print(p,versions[p],sha((root/(p+'.index')).read_bytes()))
    else:
        process(root,a,mode)
