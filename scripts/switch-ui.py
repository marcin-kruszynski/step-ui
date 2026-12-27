"""Use the original installation and an independently verified target map."""
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight


def require(condition, reason):
    if not condition:
        sys.exit(reason)


def compose(*args, data=None):
    return sp.check_output(['docker','compose',*args], input=data, text=True,
                           stderr=sp.DEVNULL, timeout=180).strip()


def switch(path, expected):
    original=preflight.original_mapping()
    raw=Path(path).read_bytes()
    require(hashlib.sha256(raw).hexdigest()==expected,'Unverified target mapping')
    target=json.loads(raw)
    require(original['images']==preflight.PACKAGED and original['compat'].get('schema')==400 and original['compat']==target['compat'],
            'Incompatible issuer or inventory')
    require(preflight.RECORD.is_file() and not preflight.PENDING.exists(),'Missing stable inventory')
    if preflight.legacy_default():
        os.environ['COMPOSE_FILE']='docker-compose.yml'
    preflight.check([], 'switch')
    model=json.loads(compose('config','--format','json'))
    live=None
    if 'step-ca' in model['services']:
        live=compose('ps','-q','step-ca')
        actual=sp.check_output(['docker','inspect','--format','{{.Image}}',live], text=True).strip()
        require(actual==preflight.issuer(model['services']),'Running issuer mismatch')
    ref,config=target['images']['ui']
    image=preflight.verified_id('ui','step-ui', (ref,config))
    # Resolve the original file order including the wizard's separator.
    settings=dict(line.split('=',1) for line in compose('config','--environment').splitlines() if '=' in line)
    files=settings.get('COMPOSE_FILE','docker-compose.yml').split(settings.get('COMPOSE_PATH_SEPARATOR') or os.pathsep)
    args=[x for f in files for x in ('-f',f)]+['-f','-']
    override=json.dumps({'services':{'step-ui':{'image':image,'environment':{
        'INITIAL_ADMIN_USERNAME':'','INITIAL_ADMIN_PASSWORD_FILE':''}}}})
    resolved=json.loads(compose(*args,'config','--format','json',data=override))
    ui=model['services']['step-ui']
    ui['image']=image
    ui['environment'].update(INITIAL_ADMIN_USERNAME='',INITIAL_ADMIN_PASSWORD_FILE='')
    require(model==resolved,'Unexpected Compose change')
    require(sp.check_output(['docker','image','inspect','--format','{{.Id}}',ref],
                            text=True).strip()==image,'Target reference changed')
    compose(*args,'up','-d','--no-deps','--no-build','--pull','never','--wait',
            '--wait-timeout','120','step-ui',data=override)
    require(live is None or compose('ps','-q','step-ca')==live,'Issuer changed')
    cid=compose('ps','-q','step-ui')
    require(sp.check_output(['docker','inspect','--format','{{.Image}} {{.Config.Image}}',cid],
                            text=True).split()==[image,image],
            'UI image changed during switch')
    print(ref)


if __name__=='__main__':
    try:
        switch(*sys.argv[1:])
    except (ValueError, KeyError, TypeError, OSError, sp.SubprocessError):
        sys.exit('Cannot verify or switch UI. Check package and running services.')
