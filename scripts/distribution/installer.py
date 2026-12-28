"""Private compatibility fixtures for the installation tests."""
import hashlib
import json
from pathlib import Path
from policy import VERSION, PREVIOUS, upgrade


def save(path,data):
    path.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')


BUNDLED_EXAMPLES=('compose.yml','compose.bundled-existing.yml','compose.bundled-existing.https.yml')

MIGRATIONS=BUNDLED_EXAMPLES[1:]+('compose.existing.yml','compose.existing.https.yml')
LEGACY=('example.env','setup.sh','setup.bat','docker-compose.yml',
        'docker-compose.https.yml')

# Preserve the flat paths used by delivered launchers, manifests and saved file lists.
ROOT=Path(__file__).resolve().parents[2]
SOURCES={name:'migration/3.3.0/'+name for name in MIGRATIONS}
SOURCES['compose.external.yml']='samples/compose.external.yml'
SOURCES.update({name:'scripts/distribution/legacy/'+name for name in (*LEGACY,'docker-compose.ca.yml')})


def source(name):
    return ROOT / SOURCES.get(name,name)


BASE_FILES=('compose.yml','compose.external.yml',*MIGRATIONS,*LEGACY,'VERSION',
            'scripts/preflight.py','scripts/switch-ui.py','scripts/configure.py',
            'scripts/init-tls.sh','scripts/check-return.py','docs/online.md',
            'docs/administration.md','docs/certificates.md','docs/deployment.md',
            'docs/distribution.md','docs/migration.md','docs/operations.md','docs/signing-operations.md')

CA_FILES=('docker-compose.ca.yml','scripts/init-step-ca.sh','scripts/issuer.json')


def write_installer(dest,a,ref,config,ca,run,*,previous=False,local_pair=False):
    version = upgrade(PREVIOUS,VERSION) if previous else VERSION
    dest.mkdir()
    files=BASE_FILES+(CA_FILES if ca else ())
    delivered=[]
    for f in files:
        reference=not ca and f in BUNDLED_EXAMPLES
        name=f+'.md' if reference else f
        delivered.append(name)
        dst=dest/name
        dst.parent.mkdir(exist_ok=True)
        s=source(f).read_text()
        if f.startswith('docs/'):
            if f=='docs/operations.md':
                s += '\n# Legacy test kit only\n\n'+source('scripts/distribution/legacy/escrow.md').read_text()
            for target, path in SOURCES.items():
                s=s.replace('](../'+path+')','](../'+target+')')
            if not ca:
                for target in BUNDLED_EXAMPLES:
                    s=s.replace('](../'+target+')','](../'+target+'.md)')
        if f=='VERSION':
            s=version+'\n'
        if local_pair and f=='scripts/switch-ui.py':
            s=s.replace('LOCAL_PAIR = None','LOCAL_PAIR = '+repr((PREVIOUS,VERSION)))
        if not ca:
            if reference:
                s=f'# {f} — reference only\n\n```yaml\n{s}```\n'
            s=s.replace("EXTERNAL_ONLY = False","EXTERNAL_ONLY = True")
            if f=="example.env":
                s="".join(line for line in s.splitlines(True) if "BUNDLED_CA_" not in line and "Bundled CA" not in line)
                s=s.replace(" (unused with --with-ca)","")
            if f in ("setup.sh","setup.bat"):
                s=s.replace("[--with-ca] ","").replace("--with-ca) bundled=true ;;","--with-ca) echo 'Bundled issuer blocked.' >&2; exit 1 ;;")
                s=s.replace('(set "bundled=1"& goto next)','(echo Bundled issuer blocked. 1>&2 & exit /b 1)')
        s=s.replace('step-ui:local',ref)
        if f=='scripts/preflight.py':
            mapping={}
            mapping['ui']=[ref,config]
            s=s.replace('PACKAGED = None','PACKAGED = '+repr(mapping))
        dst.write_text(s)
        if f == "setup.sh":
            dst.chmod(0o755)
    save(dest/'images.json',dict(images=mapping,run=run,compat=dict(
        arch=a,version=version,external=not ca,schema=400)))
    pin=hashlib.sha256((dest/'images.json').read_bytes()).hexdigest()
    script=dest/'scripts/preflight.py'
    script.write_text(script.read_text().replace('PACKAGED_HASH = None','PACKAGED_HASH = '+repr(pin)))
    # Authenticate every delivered Compose file, script and the data that
    # identifies the expected image. The verifier itself is covered by the
    # independently checked installer archive.
    manifest={f:hashlib.sha256((dest/f).read_bytes()).hexdigest() for f in delivered if f!='scripts/preflight.py'}
    save(dest/'files.json',dict(files=manifest,run=run,external=not ca))
    pin2=hashlib.sha256((dest/'files.json').read_bytes()).hexdigest()
    script.write_text(script.read_text().replace('FILES_HASH = None','FILES_HASH = '+repr(pin2)))
