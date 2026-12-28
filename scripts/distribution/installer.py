"""One installer template for local trials and the online distribution."""
import hashlib
import json
from pathlib import Path
from policy import VERSION, PREVIOUS, upgrade


def save(path,data):
    path.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')


BUNDLED_EXAMPLES=('compose.yml','compose.bundled-existing.yml','compose.bundled-existing.https.yml')

MIGRATIONS=BUNDLED_EXAMPLES[1:]+('compose.existing.yml','compose.existing.https.yml')
LEGACY=('example.env','setup.sh','setup.bat','docker-compose.yml',
        'docker-compose.https.yml','docker-compose.provisioner.example.yml')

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


def external_guide():
    guide="""# Step UI preview with an external CA

Use disposable data and a test CA only. Keep the authenticated kit intact. For standalone examples, follow **Prepare the local image** in docs/online.md in the matching source checkout. Use the same Docker engine and verify the image version and commit before starting.

## I already have a CA

For a **new panel only**, copy [external Compose](../compose.external.yml) as `compose.yml` into a new private directory with a unique project name. Change into that directory and set `COMPOSE_FILE` to `compose.yml` alone. Set CA_URL to a reachable HTTPS URL, CA_ROOT_FINGERPRINT to the independently verified fingerprint, PROVISIONER_NAME to the JWK name and PROVISIONER_PASSWORD_FILE to the container path of a read-only secret mounted on step-ui.

From that directory run `docker compose up -d`. Check `docker compose ps -a` for a successful init-state exit and a healthy step-ui. In a private interactive terminal run `docker compose exec step-ui ./main admin create`. Enter a username and a unique password of at least 12 characters. Sign in at http://localhost:3000 on the Docker host.

## Existing installations

For a **3.3.0 rehearsal**, keep the original Compose files and file selection in place until the old stack is stopped and the backup is verified.

1. Stop writes. In the original project directory, run `docker compose down` with the original project name, old files and overlays. Never use `down -v`.
2. Confirm that both `frontend` and `backend` have stopped. Verify a [complete backup](operations.md#storage-and-backups) of the stopped installation. If either check fails, stop here.
3. Only then copy the matching [HTTP](../compose.existing.yml) or [HTTPS](../compose.existing.https.yml) file into the original directory. Set `COMPOSE_FILE` to the copied filename alone, without the old overlays. Preserve the project name, `./data`, configuration, mounts, keys, CA identity and provisioner. Keep the TLS mode, host, port, certificates and OIDC callback. If unsure, stop and recover the original settings. Never downgrade to bypass a refusal.
4. Run `docker compose up -d`. Check `docker compose ps -a` for a successful init-state exit and a healthy step-ui. Sign in with the existing account and verify the original CA fingerprint and inventory before resuming writes.

## Bundled CA examples for reference only
"""
    return guide+'\n'+''.join(f'- [{name}](../{name}.md)\n' for name in BUNDLED_EXAMPLES)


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
            for target, path in SOURCES.items():
                s=s.replace('](../'+path+')','](../'+target+')')
        if f=='VERSION':
            s=version+'\n'
        if local_pair and f=='scripts/switch-ui.py':
            s=s.replace('LOCAL_PAIR = None','LOCAL_PAIR = '+repr((PREVIOUS,VERSION)))
        if not ca:
            if reference:
                s=f'# {f} — reference only\n\n```yaml\n{s}```\n'
            if f=='docs/online.md':
                s=external_guide()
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
