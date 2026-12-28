"""Run the installation image with disposable storage and no network or host paths."""
from guard import official_ca
import json
import os
import subprocess
import shutil
import time
import tempfile
from pathlib import Path

from guard import POLICY, check_image, docker, project, require

LEGACY = Path('scripts/distribution/legacy')
image = os.environ['project'] + '-current-backend'
check_image(image, set())
actual = docker('image','inspect','-f','{{.Id}}',image).decode()
with project(POLICY) as (name, flags):
    labels = {'s37.owner': os.environ['owner']}
    # Simulate interruption between mkdir and mode creation, exclusively on tmpfs.
    for fixture in ("mkdir /managed/leaf", "mkdir /managed/leaf; touch /managed/leaf/.pending",
                    "ln -s /tmp /managed/leaf", "mkdir /managed/leaf /managed/.issue"):
        probe = ('run','-i','--rm',*flags,'--pull=never','--network=none','--user','0',
                 '--read-only','--tmpfs','/managed','-e','STEP_UI_TLS_MODE=step-ca',
                 '-e','STEP_UI_HOST=localhost','-e','STEP_UI_HTTPS_BIND=127.0.0.1:8443',
                 image,'sh','-ec',fixture+'; sh -s 1000:1000; test "$(cat /managed/mode)" = step-ca')
        try:
            docker(*probe, data=Path('scripts/init-tls.sh').read_bytes())
        except subprocess.CalledProcessError as e:
            require(fixture!="mkdir /managed/leaf" and e.returncode==1, 'unexpected TLS refusal')
        else:
            require(fixture=="mkdir /managed/leaf", 'unsafe TLS resume')
    print('PASS only empty initial TLS leaf resumed')
    ca = official_ca()
    check_image(ca, {'/home/step'})
    anchor = docker('run','-d',*flags,'--pull=never','--network=none','--user','0',
                    '--tmpfs','/home/step','--tmpfs','/state','--tmpfs','/client','--tmpfs','/escrow',
                    '-e','BUNDLED_CA_HOST=localhost','-e','STEP_UI_UID=1000','-e','STEP_UI_GID=1000',
                    '--entrypoint','/bin/bash',ca,'-c','sleep 300').decode()
    docker('exec','-i',anchor,'bash','-s',data=Path('scripts/init-step-ca.sh').read_bytes())
    docker('exec','-d',anchor,'step-ca','/home/step/pki/config/ca.json',
           '--password-file','/home/step/pki/secrets/ca-password')
    pin = docker('exec',anchor,'step','certificate','fingerprint','/home/step/pki/certs/root_ca.crt').decode()
    for _ in range(60):
        try:
            docker('exec',anchor,'step','ca','health','--ca-url',POLICY['ca'],'--root','/home/step/pki/certs/root_ca.crt')
            break
        except subprocess.CalledProcessError:
            time.sleep(.25)
    else:
        raise RuntimeError('test issuer failed')
    # Render the installation contract first, with synthetic file input only.
    with tempfile.NamedTemporaryFile(mode='w') as settings:
        settings.write(f'STEP_UI_IMAGE={image}\nPROVISIONER_PASSWORD_FILE=/etc/hostname\nCA_URL={POLICY["ca"]}\n')
        settings.flush()
        model = json.loads(docker('compose','-p',name,'--env-file',settings.name,
                                  '--project-directory',os.getcwd(),'-f',str(LEGACY/'docker-compose.yml'),'config','--format','json'))
    require(set(model) == {'name','services','networks'} and set(model['services']) == {'step-ui'},
            'unexpected installation resources')
    ui = model['services']['step-ui']
    require(set(ui) <= {'restart','command','entrypoint','environment','image','networks',
                        'stop_grace_period','user','volumes','ports'} and
            ui.get('command') is None and ui.get('entrypoint') is None and ui['image'] == image,
            'unexpected installation execution options')
    require(ui['user']=='1000:1000' and ui['stop_grace_period']=='1m25s','unexpected runtime settings')
    port, = ui.pop('ports')
    require(port['host_ip']=='127.0.0.1' and port['target']==8080 and str(port['published'])=='3000',
            'unsafe binding')
    mount, = ui['volumes']
    require(mount['type']=='bind' and mount['target']=='/app/data' and
            mount['source']==os.path.abspath('data') and not mount.get('read_only'), 'wrong inventory')
    env = ui['environment']
    expected = dict(STEP_UI_TLS_MODE='off',DB_PATH='/app/data/certs.db', STEPPATH='/tmp/step', PORT='8080',
                    PROVISIONER_PASSWORD_FILE='/etc/hostname', CA_URL=POLICY['ca'],
                    STEP_UI_ORIGIN='http://localhost:3000', STEP_UI_PROJECT=name, STEP_UI_INSTALL='restart')
    require({k:v for k,v in env.items() if v} == expected, 'unsafe or missing installation environment')
    # Preserve the rendered service. Replace only host exposure, restart,
    # storage source and logging. Never start the unisolated configuration.
    del model['networks'], ui['networks']
    env.update(CA_ROOT_FINGERPRINT=pin)
    ui.update(network_mode='container:'+anchor, restart='no', pull_policy='never', labels=labels, logging={'driver':'none'})
    ui['volumes'] = [dict(type='volume',source='inventory',target=mount['target'])]
    model['volumes'] = {'inventory': {'labels':labels}}

    def compose(*args):
        return docker('compose','-p',name,'-f','-',*args,data=json.dumps(model).encode())

    compose('run','--rm','--no-deps','--pull','never','-T','-e','STEP_UI_INSTALL=new','step-ui','step-ui','initialize')
    compose('up','-d','--no-build','--pull','never','step-ui')
    cid = compose('ps','-q','step-ui').decode()
    require(docker('inspect','-f','{{.Image}}',cid).decode()==actual,'wrong image')
    for _ in range(60):
        try:
            docker('exec',cid,'./main','healthcheck')
            break
        except subprocess.CalledProcessError:
            time.sleep(.25)
    else:
        raise RuntimeError('image did not start')
    docker('exec',cid,'sh','-ec','test -s data/certs.db && step version')
    def maintenance(expected):
        with tempfile.TemporaryDirectory() as work, tempfile.NamedTemporaryFile(mode='w',suffix='.json') as override:
            shutil.copyfile(LEGACY/'setup.sh',Path(work)/'setup.sh')
            (Path(work)/'scripts').mkdir()
            shutil.copyfile('scripts/preflight.py',Path(work)/'scripts/preflight.py')
            json.dump(model,override)
            override.flush()
            result=subprocess.run(['bash','setup.sh','doctor'],cwd=work,capture_output=True,timeout=60,
                                  env={'PATH':'/usr/bin:/bin:/usr/local/bin','HOME':'/nonexistent',
                                       'COMPOSE_FILE':override.name,'COMPOSE_PROJECT_NAME':name})
        require(result.returncode == expected,'unexpected maintenance status')
        if not expected:
            require(b'Verified restart project' in result.stdout,'missing doctor result')
    maintenance(1)
    compose('stop','step-ui')
    require(docker('inspect','-f','{{.State.ExitCode}}',cid)==b'0','shutdown failed')
    maintenance(0)
    print('PASS setup doctor rejected concurrent server and verified stopped installation')
    # Recreate the same service with an empty replacement volume, retaining
    # every environment setting from the successful installation.
    model['volumes']['replacement']={'labels':labels}
    ui['volumes'][0]['source']='replacement'
    compose('up','-d','--no-build','--pull','never','--force-recreate','step-ui')
    replacement=compose('ps','-aq','step-ui').decode()
    require(docker('wait',replacement,timeout=20)==b'1','replacement initialized')
    docker('run','--rm',*flags,'--pull=never','--network=none','--volumes-from',replacement+':ro',
           image,'sh','-ec','test -z "$(ls -A /app/data)"')
    print('PASS identical server configuration refused empty external inventory without creating files')
    # A missing export must fail before creating an inventory.
    bad = docker('create',*flags,'--pull=never','--network=container:'+anchor,'--tmpfs','/app/web',
                 '-e','STEP_UI_PROJECT='+name,'-e','STEP_UI_INSTALL=new','-e','CA_URL='+POLICY['ca'],
                 '-e','CA_ROOT_FINGERPRINT='+pin,
                 '-e','PROVISIONER_PASSWORD_FILE=/etc/hostname',image,'step-ui','initialize').decode()
    docker('start',bad)
    require(docker('wait',bad,timeout=15)==b'1','accepted missing export')
    require(b'certs.db' not in docker('diff',bad),'opened inventory before validation')
print('PASS Compose, PID 1 shutdown, damaged export rejected',actual)
