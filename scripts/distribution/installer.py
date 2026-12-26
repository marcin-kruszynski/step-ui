"""One installer template for local trials and the online distribution."""
import hashlib
import json
from pathlib import Path
from policy import VERSION


def save(path,data):
    path.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')


BUNDLED_EXAMPLES=('compose.trial.yml','compose.bundled-existing.yml','compose.bundled-existing.https.yml')

BASE_FILES=BUNDLED_EXAMPLES+('compose.external.yml','compose.existing.yml','compose.existing.https.yml',
            'VERSION','example.env','setup.sh','setup.bat','docker-compose.yml',
            'docker-compose.https.yml','docker-compose.provisioner.example.yml',
            'scripts/preflight.py','scripts/switch-ui.py','scripts/configure.py',
            'scripts/init-tls.sh','scripts/check-return.py','docs/online.md','docs/START-PL.md','docs/distribution.md','docs/migration.md','docs/operations.md','docs/signing-operations.md')

CA_FILES=('docker-compose.ca.yml','scripts/init-step-ca.sh','scripts/issuer.json')


def external_guide(polish):
    if polish:
        guide="""# Wewnętrzna próba Step UI z zewnętrznym CA

Nowy panel — [Compose bez lokalnego CA](../compose.external.yml). Ustaw CA_URL, CA_ROOT_FINGERPRINT, PROVISIONER_NAME i PROVISIONER_PASSWORD_FILE ze ścieżką do zamontowanego sekretu.

Istniejący panel — po zatrzymaniu starego zestawu zachowaj projekt, ./data, konfigurację, montowania i klucze. Użyj [HTTP](../compose.existing.yml) albo [HTTPS](../compose.existing.https.yml) zgodnie z poprzednim trybem.

Zapisz wybrany plik jako `compose.yml`. Użyj tylko tego pliku w COMPOSE_FILE, bez starych nakładek. Podaj nazwę obrazu z laboratorium i uruchom `docker compose up -d`. Tylko dla nowego panelu wykonaj `docker compose exec step-ui ./main admin create`.

## Przykłady z lokalnym CA tylko do wglądu
"""
    else:
        guide="""# Internal Step UI trial with an external CA

## I already have a CA

For a new panel use [external Compose](../compose.external.yml). Set CA_URL, CA_ROOT_FINGERPRINT, PROVISIONER_NAME and PROVISIONER_PASSWORD_FILE pointing to the mounted secret.

## Existing installations

Stop the old stack and keep the project, ./data, configuration and keys. Preserve the existing protocol with [HTTP](../compose.existing.yml) or [HTTPS](../compose.existing.https.yml). See [storage and recovery](operations.md#storage-and-backups).

Save your selection as `compose.yml` and use only that file in COMPOSE_FILE. Keep existing mounts. Use the lab image reference and run `docker compose up -d`. Only for a new panel run `docker compose exec step-ui ./main admin create`.

## Bundled CA examples for reference only
"""
    return guide+'\n'+''.join(f'- [{name}](../{name}.md)\n' for name in BUNDLED_EXAMPLES)


def write_installer(dest,a,ref,config,ca,run):
    dest.mkdir()
    files=BASE_FILES+(CA_FILES if ca else ())
    delivered=[]
    for f in files:
        reference=not ca and f in BUNDLED_EXAMPLES
        name=f+'.md' if reference else f
        delivered.append(name)
        dst=dest/name
        dst.parent.mkdir(exist_ok=True)
        s=Path(f).read_text()
        if not ca:
            if reference:
                s=f'# {f} — reference only / tylko do wglądu\n\n```yaml\n{s}```\n'
            if f in ('docs/START-PL.md','docs/online.md'):
                s=external_guide(f=='docs/START-PL.md')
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
        arch=a,version=VERSION,external=not ca,schema=400)))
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
