"""One loopback namespace, no published ports. Snapshots never leave Docker."""
from guard import official_ca
import re
import json
import base64
import os
from concurrent.futures import ThreadPoolExecutor
from sample import metadata, stable
import sys
import time
import tempfile
import subprocess
from pathlib import Path
from guard import LOCAL_OIDC, POLICY, check_run, check_image, docker, project, require

HERE = Path(__file__).resolve().parent
LEGACY = HERE.parents[1]/'scripts/distribution/legacy'
CURRENT = (HERE.parents[1]/'VERSION').read_text().strip()
NEW = '3.3.0'
OLD = '3.2.0'


def lab(prefix, scenario):
    with project(POLICY) as (name, flags):
        owned = set()
        anchor = None

        def volume(key):
            v = name + '-' + key
            require(not docker('volume', 'ls', '-q', '--filter', 'name=^'+v+'$'), 'volume collision')
            docker('volume', 'create', *flags[:4], v)
            require(docker('volume', 'inspect', '-f', '{{index .Labels "s37.owner"}}', v).decode()
                    == flags[3].split('=')[1], 'wrong owner')
            owned.add(v)
            return v

        def run(*args, net='none', data=None):
            check_run(args, owned, net, anchor)
            return docker('run', '--pull=never', *flags, '--network', net, *args, data=data, timeout=100)

        browser = prefix+'-browser'
        migration = scenario.startswith('3.')
        early = migration and scenario < OLD
        target = 'current' if migration or scenario in ('browser','dev') else NEW
        ca = official_ca() if target=='current' else prefix+'-'+target+'-ca'
        secure = scenario == NEW
        oidc = LOCAL_OIDC.copy()
        if secure:
            ca=prefix+'-'+NEW+'-ca'
            oidc['OIDC_REDIRECT_URL']='https://localhost:8443/api/auth/oidc/callback'
        check_image(browser, set())
        check_image(ca, {'/home/step'})
        for release in ([OLD, target] if scenario == 'transition' else [target]):
            for component in (('backend',) if target == 'current' else ('frontend', 'backend')):
                check_image(prefix+'-'+release+'-'+component, set())
        if migration:
            check_image(prefix+'-'+scenario+'-backend', set())
            if not early:
                check_image(prefix+'-'+scenario+'-frontend', set())
        if scenario == 'baseline':
            check_image(prefix+'-caddy', set())
        uid,gid = ('12345','12346') if scenario=='3.1.1' else ('1000','1000')
        login = volume('login')
        managed = volume('managed')
        anchor = run('-d', '-v',managed+':/managed:ro','-v', login+':/login', '--tmpfs', '/tmp', browser, 'sleep', '1800').decode()
        net = 'container:'+anchor
        docker('exec', anchor, 'sh', '-ec',
               'node -p "crypto.randomUUID()" >/login/admin; chown '+uid+' /login/admin; chmod 400 /login/admin')
        docker('cp', str(HERE/'probe.cjs'), anchor+':/lab/probe.cjs')

        def storage(key):
            return [volume(key+'-'+kind) for kind in ('authority', 'client', 'inventory')]

        def clone(src, key):
            dst = volume(key)
            run('-v', src+':/src:ro', '-v', dst+':/dst', browser, 'sh', '-ec',
                'cp -a /src/. /dst/ && diff -qr /src /dst')
            return dst

        def copy(src, key):
            return [a if migration and i == 0 else clone(a, key+str(i)) for i,a in enumerate(src)]

        def empty(key):
            dst=volume(key)
            run('-v',dst+':/data',browser,'sh','-ec','chown '+uid+':'+gid+' /data; chmod 700 /data')
            return dst

        active_issuer = None
        initial = storage('original')
        mixed = migration and scenario in ('3.1.1',NEW)
        if mixed:
            # Exercise the bundled init-data command on a new lab volume.
            # Historical images subsequently populate it as the service user.
            command=json.loads(docker('compose','-p',name,'-f',str(LEGACY/'docker-compose.yml'),'-f',str(LEGACY/'docker-compose.ca.yml'),
                                      'config','--format','json'))['services']['init-data']['command']
            require(command[:2]==['sh','-ec'] and command[3]=='init-data','unexpected initializer')
            run('--mount','type=volume,source='+initial[2]+',target=/app/data,volume-nocopy',
                browser,'sh','-ec',command[2].replace('$$','$'),'init-data',uid+':'+gid)
            run('-v',initial[2]+':/d:ro',browser,'sh','-ec',
                'test "$(stat -c %u:%g:%a /d)" = "$1:700"; test "$(stat -c %u:%g:%a /d/.step-ui-bootstrap)" = 0:0:644',
                'verify',uid+':'+gid)
            run('--user',uid+':'+gid,'-v',initial[2]+':/d',browser,'sh','-ec',
                'umask 007; echo fixture >/d/.group-file; test "$(stat -c %a /d/.group-file)" = 660')
            print('PASS init-data root marker mode 644 and service file 660, UID GID',uid,gid,flush=True)
        else:
            run('-v', initial[2]+':/data', browser, 'sh', '-ec', 'chown '+uid+':'+gid+' /data; chmod 700 /data')
        if scenario in ('browser','dev'):
            run('-v',initial[2]+':/data',browser,'sh','-ec','node -p "crypto.randomUUID()" >/data/.step-ui-bootstrap')
        run('-i', '--user', '0', '--entrypoint', '/bin/bash', '--tmpfs', '/home/step', '--tmpfs', '/escrow',
            '-v', initial[0]+':/state', '-v', initial[1]+':/client', '-v', initial[2]+':/inventory:ro',
            '-e', 'BUNDLED_CA_HOST=localhost', '-e', 'STEP_UI_UID='+uid, '-e', 'STEP_UI_GID='+gid,
            ca, '-s', data=((HERE.parents[2]/NEW if secure else HERE.parents[1])/'scripts/init-step-ca.sh').read_bytes())

        external = migration and scenario == OLD
        if migration:
            docker('cp',str(HERE/'issuer.cjs'),anchor+':/lab/issuer.cjs')
            docker('exec','-d',anchor,'node','issuer.cjs','tls' if secure else 'http')
            root = run('-v', initial[1]+':/client:ro', '-v', login+':/login', browser, 'node','-e',
                       """const c=require('/client/connection.json'), fs=require('fs')
                       fs.writeFileSync('/login/pass',c.password)
                       fs.writeFileSync('/login/key',crypto.randomUUID())
                       fs.copyFileSync('/login/key','/login/saved')
                       process.stdout.write(c.fingerprint)""").decode()
            require(re.fullmatch('[a-f0-9]{64}',root),'invalid root')

            docker('exec','-i',anchor,'sh','-ec','cat >/login/VERSION',
                   data=(HERE.parents[2]/scenario/'VERSION').read_bytes())
            docker('exec','-i',anchor,'sh','-ec','cat >/login/config',
                   data=json.dumps(dict(project=name,root=root,oidc=oidc)).encode())

        def identify(source):
            return run('--user',uid+':'+gid,'-v',source+':/source:ro','-v',login+':/release:ro',
                       '-e','STEP_UI_PROJECT='+name,*(['-e','SETTINGS_KEY_FILE=/release/key'] if external else []),
                       prefix+'-current-backend','step-ui','identify').decode()

        def counters():
            issued=int(docker('exec',active_issuer,'sh','-ec','wc -l </tmp/events'))
            deliveries=int(docker('exec',anchor,'sh','-ec','wc -l </tmp/deliveries'))
            require(deliveries==0,'unexpected notification')
            return issued, deliveries

        def witness(key, missing=None):
            v=volume(key)
            for field,value in [('issuer',str(counters()[0]).encode()),('access',docker('exec',anchor,'cat','/tmp/groups'))]:
                if field!=missing:
                    run('-i','-v',v+':/evidence',browser,'sh','-ec','cat >/evidence/'+field,data=value)
            return v

        def start_issuer(state,network):
            return run('-d', '-v', state+':/home/step', '-e', 'STEPPATH=/home/step/pki',
                             '--entrypoint', '/bin/bash', ca, '-ec',
                             'touch /tmp/events; exec step-ca /home/step/pki/config/ca.json '
                             '--password-file /home/step/pki/secrets/ca-password '
                             '> >(while IFS= read -r line; do case "$line" in *"/sign"*|*"/revoke"*|*"/renew"*) echo event >> /tmp/events;; esac; done) 2>&1',
                             net=network).decode()

        def restore_issuer(backup):
            # Never attach the rehearsal issuer to the panel network.
            before=counters(),docker('inspect','-f','{{.State.StartedAt}}',active_issuer)
            restored=clone(backup,'restored-ca')
            run('-v',restored+':/ca:ro',browser,'sh','-ec',
                'test -n "$(ls -A /ca/pki/db)" && test -s /ca/pki/config/ca.json')
            isolated=start_issuer(restored,'none')
            require(docker('inspect','-f','{{.HostConfig.NetworkMode}}',isolated)==b'none','connected rehearsal CA')
            deadline=time.monotonic()+60
            while True:
                try:
                    docker('exec',isolated,'step','ca','health','--ca-url',POLICY['ca'],
                           '--root','/home/step/pki/certs/root_ca.crt')
                    break
                except subprocess.CalledProcessError:
                    require(time.monotonic()<deadline,'restored CA failed health')
                    time.sleep(.25)
            require(docker('exec',isolated,'step','certificate','fingerprint',
                           '/home/step/pki/certs/root_ca.crt').decode()==root,'restored CA identity')
            docker('exec',isolated,'bash','-ec',
                   'set -o pipefail; cd /home/step/pki; step certificate verify certs/intermediate_ca.crt --roots certs/root_ca.crt; '
                   'step ca provisioner list --ca-url https://127.0.0.1:9000 --root certs/root_ca.crt | '
                   """jq -e 'any(.[]; .name == "step-ui" and .type == "JWK")' >/dev/null""")
            require(docker('exec',isolated,'cat','/tmp/events')==b'','unexpected restored issuer activity')
            docker('stop','-t','15',isolated)
            require(docker('inspect','-f','{{.State.ExitCode}}',isolated)==b'0','restore shutdown')
            docker('rm','-v',isolated)
            require(before==(counters(),docker('inspect','-f','{{.State.StartedAt}}',active_issuer)),'original issuer changed')
            print('PASS offline CA restored to empty volume, DB byte match, isolated health, root, chain, provisioner, signing 0, original unchanged',flush=True)

        def boot(version, disks, mode, measure=False):
            print('Starting', target if version == NEW and not migration else version, mode, flush=True)
            state, client, db = disks
            start = time.monotonic()
            nonlocal active_issuer
            if migration and active_issuer:
                issuer=active_issuer
                require(state==initial[0],'issuer storage changed')
            else:
                issuer = start_issuer(state,net)
                active_issuer=issuer
            def wait(cid, *command):
                while time.monotonic()-start < 65:
                    require(docker('inspect', '-f', '{{.State.Running}}', cid) == b'true', 'service exited')
                    try:
                        docker('exec', cid, *command, timeout=55 if scenario == 'dev' else 8)
                        return round(time.monotonic()-start, 3)
                    except subprocess.CalledProcessError:
                        time.sleep(.2)
                raise RuntimeError('readiness timeout')
            ca_time = wait(issuer, 'step', 'ca', 'health', '--ca-url', POLICY['ca'],
                           '--root', '/home/step/pki/certs/root_ca.crt')
            current = version == 'current' if migration else target == 'current'
            base = prefix+'-'+(version if migration else target if version == NEW else version)+'-'
            tls = secure and current
            node_args=['-e','NODE_EXTRA_CA_CERTS=/managed/leaf/root.crt'] if secure else []
            through_proxy = False
            trial_tls = work_tls if tls else None
            def start_api(component, database=db, connection=client, command=None, fault=None):
                extra = ['-e','STEP_UI_PROJECT='+name,'-e','STEP_UI_INSTALL='+('new' if command=='initialize' or fault=='stale' else 'restart')]
                if migration and scenario==NEW and mode in ('seed','rollback') and not command and not fault:
                    storage_tls=managed if mode=='seed' else restored_tls if mode=='rollback' else work_tls
                    extra += ['-v',storage_tls+':/managed','-e','STEP_UI_TLS_DIR=/managed','-e','STEP_UI_TLS_HOST=localhost']
                if tls and fault!='legacy':
                    extra += ['-v',trial_tls+':/managed','-e','STEP_UI_TLS_DIR=/managed',
                              '-e','STEP_UI_TLS_HOST=localhost','-e','PORT=8443']
                if migration and not early:
                    for k,v in oidc.items():
                        extra += ['-e',k+'='+v]
                if external:
                    extra += ['-e','CA_ROOT_FINGERPRINT='+root,'-e','PROVISIONER_PASSWORD_FILE=/login/pass',
                              '-e','SETTINGS_KEY_FILE=/login/key']
                else:
                    extra += ['-e','BUNDLED_CA_CONNECTION=/client/connection.json']
                if migration and command in ('doctor','migrate'):
                    extra += ['-v', source+':/source:ro','-v', reference+':/backup:ro',
                              '-e','STEP_UI_SOURCE_ID='+source_id,
                              '-e','STEP_UI_SOURCE='+('3.1.0' if fault=='version' else scenario),
                              '-e','STEP_UI_TRUSTED_ROOT='+root,'-e','STEP_UI_EXPECTED_PROJECT='+name,
                              '-e','STEP_UI_KNOWN_RECORD='+record]
                    if secure and fault in ('files-ok','files-live','files-backup','files-both','files-alias'):
                        live=other_pair if fault in ('files-live','files-both') else original_pair
                        saved=second_pair if fault in ('files-backup','files-both') else original_pair if fault=='files-alias' else saved_pair
                        extra += ['-v',files_backup+':/backup-tls:ro','-e','STEP_UI_TLS_SOURCE_ID='+files_id,
                                  '-v',live+':/supplied:ro','-v',saved+':/backup-supplied:ro']
                    elif secure:
                        extra += ['-v',saved_tls+':/backup-tls:ro','-e','STEP_UI_TLS_SOURCE_ID='+tls_id]
                    if external:
                        extra += ['-v',saved_login+':/backup-keys:ro']
                        if fault=='alias':
                            extra += ['-e','SETTINGS_KEY_FILE=/backup-keys/saved']
                if scenario=='3.1.1':
                    extra += ['--user',uid+':'+gid,'-e','HOME=/tmp']
                if fault=='project':
                    extra += ['-e','STEP_UI_EXPECTED_PROJECT=another']
                if fault=='root':
                    extra += ['-e','STEP_UI_TRUSTED_ROOT='+'0'*64]
                if fault=='record':
                    extra += ['-e','STEP_UI_KNOWN_RECORD=missing/0']
                if fault=='uid':
                    extra += ['--user','23456:23456']
                if fault=='key':
                    extra += ['-e','SETTINGS_KEY_FILE=/login/key']
                return run(*([] if command else ['-d']), '--mount','type=volume,source='+database+',target=/app/data,volume-nocopy', '-v', connection+':/client:ro', '-v', login+':/login:ro',
                      '-e', 'DB_PATH=/app/data/certs.db', '-e', 'STEPPATH=/tmp/step',
                      '-e', 'CA_URL='+('https://localhost:9443' if through_proxy else POLICY['ca']), '-e', 'PROVISIONER_NAME=step-ui', *extra,
                      *(['-e','INITIAL_ADMIN_USERNAME=operator','-e','INITIAL_ADMIN_PASSWORD_FILE=/login/admin'] if mode=='seed' else []),
                      '-e', 'STEP_UI_ORIGIN='+('https://localhost:8443' if secure and fault!='legacy' else 'http://localhost:'+('8080' if current and scenario!='dev' and fault!='legacy' else '3000')),
                      prefix+'-'+scenario+'-backend' if fault=='legacy' else base+component, *(['step-ui',command] if command else
                      ['sh','-ec','export INITIAL_ADMIN_PASSWORD="$(cat /login/admin)"; exec ./main']
                      if version=='3.0.0' else []), net=net).decode()

            if migration and mode in ('upgrade','damage'):
                def fingerprint():
                    return run('-v',db+':/db:ro','-v',client+':/client:ro','-v',state+':/ca:ro',
                               '-v',source+':/source:ro','-v',reference+':/backup:ro',
                               '-v',login+':/login:ro','-v',managed+':/tls:ro',browser,'sh','-ec',
                               'cd /; find db client ca source backup login tls -printf "%p %m %u %g %y\\n" | sort; '
                               'find db client ca source backup login tls -type f -exec sha256sum {} + | sort'), counters()
                def mounted_tls():
                    if not trial_tls:
                        return None
                    return run('-v',trial_tls+':/trial:ro',browser,'sh','-ec',
                               'cd /trial; find . -printf "%p %m %u %g %y %l\\n" | sort; '
                               'find . -type f -exec sha256sum {} + | sort')
                before=fingerprint()
                if mode=='upgrade' and scenario==NEW:
                    # Even a regression in the launcher must stay inside the
                    # disposable loopback network and owned project volumes.
                    service=dict(image=base+'backend',network_mode=net,pull_policy='never',
                                 restart='no',logging={'driver':'none'},labels={'s37.owner':os.environ['owner']},
                                 environment=dict(STEP_UI_PROJECT=name,CA_URL=POLICY['ca'],
                                     BUNDLED_CA_CONNECTION='/client/connection.json',STEP_UI_TLS_DIR='/managed',
                                     STEP_UI_TLS_HOST='localhost',STEP_UI_ORIGIN='https://localhost:8443'),
                                 volumes=['inventory:/app/data','client:/client:ro','tls:/managed'])
                    volumes={k:dict(name=v,external=True) for k,v in
                             [('inventory',source),('client',client),('tls',managed)]}
                    model=dict(name=name,services={'step-ui':service},volumes=volumes)
                    def services():
                        ids=docker('ps','-q','--filter','label=com.docker.compose.project='+name).split()
                        require(not docker('ps','-aq','--filter','label=com.docker.compose.project='+name,
                                           '--filter','label=com.docker.compose.service=step-ui'),'unexpected panel service')
                        return docker('inspect','-f','{{.Id}} {{.State.Status}} {{.State.StartedAt}} {{.RestartCount}}',*ids)
                    previous=services()
                    with tempfile.NamedTemporaryFile(mode='w',suffix='.json') as file:
                        json.dump(model,file)
                        file.flush()
                        env=dict(PATH=os.environ['PATH'],HOME='/nonexistent',
                                 DOCKER_HOST=os.environ['DOCKER_HOST'],COMPOSE_DISABLE_ENV_FILE='1',
                                 COMPOSE_PROJECT_NAME=name,COMPOSE_FILE=file.name)
                        launcher=['bash',str(LEGACY/'setup.sh'),'--']
                        subprocess.run([*launcher,'config','--quiet'],env=env,capture_output=True,check=True,timeout=30)
                        for args in (['up'],['-p',name,'start']):
                            result=subprocess.run([*launcher,*args],env=env,capture_output=True,timeout=30)
                            require(result.returncode==2 and b'Only Compose diagnostics' in result.stderr,
                                    'launcher forwarded a raw start')
                            require(services()==previous and before==fingerprint(),'raw start changed services or storage')
                    print('PASS raw up and start refused on 3.3, config allowed, services CA TLS client data unchanged',flush=True)
                faults=[]
                if mode=='upgrade':
                    for disk in (source,db):
                        bypass=start_api('backend',disk,fault='stale')
                        require(docker('wait',bypass,timeout=20)==b'1','ordinary start changed storage')
                        docker('rm','-fv',bypass)
                        require(before==fingerprint(),'restart wrote before refusal')
                    print('PASS stale new refused on 3.x and empty replacement',flush=True)
                    if scenario==NEW:
                        faults=['project','root','record','uid','key','tls-empty','tls-mode','tls-pair','tls-root']
                    elif external:
                        faults=['alias']
                    elif scenario=='3.1.1':
                        faults=['version']
                else:
                    faults=[damage]
                if mode=='upgrade' and scenario==NEW:
                    trial_tls=files_mode=empty('supplied-mode')
                    run('-v',trial_tls+':/t',browser,'sh','-ec','echo files >/t/mode; chmod 444 /t/mode')
                    files_backup=clone(trial_tls,'mode-copy')
                    original_pair=empty('original-pair')
                    other_pair=empty('other-pair')
                    for volume_id in (original_pair,other_pair):
                        run('-v',volume_id+':/pair',base+'backend','sh','-ec',
                            'umask 077; openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE -keyout /pair/privkey.pem -out /pair/cert.pem')
                    saved_pair=clone(original_pair,'pair-backup')
                    second_pair=clone(other_pair,'other-backup')
                    files_id=run('-v',trial_tls+':/managed:ro','-v',original_pair+':/supplied:ro','-v',client+':/client:ro',
                                 '-e','BUNDLED_CA_CONNECTION=/client/connection.json','-e','STEP_UI_TLS_DIR=/managed',
                                 '-e','STEP_UI_TLS_HOST=localhost',base+'backend','step-ui','tls-id').decode()
                    require(re.fullmatch('[a-f0-9]{64}',files_id),'source files identity')
                    prior_tls=mounted_tls()
                    start_api('backend',command='doctor',fault='files-ok')
                    require(prior_tls==mounted_tls(),'files doctor changed TLS')
                    require(before==fingerprint(),'files doctor changed inventory')
                    print('PASS doctor original supplied pair and independent copy',flush=True)
                    faults.extend(['files-live','files-backup','files-both','files-alias'])
                    trial_tls=work_tls
                for fault in faults:
                    if fault.startswith('files-'):
                        trial_tls=files_mode
                    if fault.startswith('tls-'):
                        trial_tls=clone(work_tls,fault)
                        run('-v',trial_tls+':/t',browser,'sh','-ec',{'tls-empty':'rm -r /t/mode /t/leaf','tls-mode':'rm /t/mode',
                            'tls-pair':'echo mismatch >> /t/leaf/site.pem','tls-root':'echo mismatch >> /t/leaf/root.crt'}[fault])
                    for command in ('doctor','migrate'):
                        prior_tls=mounted_tls()
                        try:
                            start_api('backend',command=command,fault=fault)
                        except subprocess.CalledProcessError as e:
                            require(e.returncode==1 and (mode!='damage' or reason in e.stderr),'unexpected refusal '+fault)
                        else:
                            raise RuntimeError('accepted '+fault)
                        require(before==fingerprint(),'inventory or CA changed after refusal')
                        require(prior_tls==mounted_tls(),'mounted TLS changed after refusal')
                    if tls: trial_tls=work_tls
                    print('PASS doctor and migrate unchanged after refusal',fault,'CA delta 0 deliveries 0',flush=True)
                if mode=='damage':
                    return
                if scenario==NEW:
                    separate=clone(source,'legacy-private')
                    legacy=start_api('backend',separate,fault='legacy')
                    start=time.monotonic()
                    wait(anchor,'node','-e',"fetch('http://127.0.0.1:8080/health').then(r=>process.exit(r.ok?0:1))")
                for command in ('doctor','migrate'):
                    try:
                        result=start_api('backend',command=command)
                    except subprocess.CalledProcessError as e:
                        category=next((x for x in ('schema','issuer','backup','configuration','OIDC','source','binding','target','journal','inventory','permissions','copy','mount','settings','migration') if x.encode() in e.stderr),'unknown')
                        raise RuntimeError(command+' failed '+category) from None
                    require('Verified' in result, 'missing result')
                    print('PASS',command,flush=True)
                    if scenario==NEW and command=='doctor':
                        docker('exec',anchor,'node','-e',"""fetch('http://localhost:8080/api/auth/login',{
                            method:'POST',headers:{Origin:'http://localhost:3000','Content-Type':'application/json'},
                            body:JSON.stringify({username:'operator',password:require('fs').readFileSync('/login/admin','utf8').trim()})
                        }).then(r=>process.exit(r.ok?0:1))""")
                        require(before==fingerprint(),'legacy write reached migration storage')
                        print('PASS delayed live 3.3 writer confined to independent volume',flush=True)
                if mixed:
                    run('-v',source+':/in:ro','-v',reference+':/saved:ro','-v',db+':/out:ro',browser,'sh','-ec',
                        'for file in .step-ui-bootstrap .group-file; do cmp /in/$file /out/$file; cmp /in/$file /saved/$file; '
                        'test "$(stat -c %u:%g /out/$file)" = "$1"; done; '
                        'test "$(stat -c %u:%g:%a /in/.step-ui-bootstrap)" = 0:0:644; '
                        'test "$(stat -c %a /in/.group-file)" = 660; test "$(stat -c %a /out/.group-file)" = 640',
                        'verify',uid+':'+gid)
                    require(identify(source)==source_id and identify(reference)==source_id,'source metadata changed')
                    print('PASS mixed owners and umask, both inputs unchanged, marker preserved on service-owned destination',flush=True)
                if scenario==NEW:
                    docker('stop','-t','15',legacy)
                    docker('rm','-v',legacy)
                start=time.monotonic()
            if current and not migration:
                start_api('backend',command='initialize')
            if scenario == 'browser':
                check_image(base+'previous', set())
                wrong, blank = volume('wrong'), volume('empty')
                run('-v', client+':/src:ro', '-v', wrong+':/dst', '-v', blank+':/db', browser, 'sh','-ec',
                    """chown 1000 /db; node -e "let c=require('/src/connection.json'); c.fingerprint='0'.repeat(64);require('fs').writeFileSync('/dst/connection.json',JSON.stringify(c))" """)
                try:
                    start_api('backend',blank,command='initialize')
                except subprocess.CalledProcessError as e:
                    require(b'incomplete CA bootstrap' in e.stderr,'incorrect bootstrap refusal')
                else:
                    raise RuntimeError('accepted missing bootstrap')
                run('-v',blank+':/db:ro',browser,'sh','-ec','test -z "$(ls -A /db)"')
                print('PASS incomplete bootstrap refused without inventory',flush=True)
                # Probe the same stopped, initialized inventory and issuer twice.
                run('-v',wrong+':/dst',browser,'sh','-ec',
                    'chown 1000:1000 /dst/connection.json; chmod 400 /dst/connection.json')
                start_api('backend',command='doctor')
                try:
                    start_api('backend',connection=wrong,command='doctor')
                except subprocess.CalledProcessError as e:
                    require(e.returncode==1 and b'cannot verify live CA root' in e.stderr,
                            'incorrect fingerprint refusal')
                else:
                    raise RuntimeError('wrong CA accepted')
                print('PASS live issuer verified, wrong fingerprint refused on same inventory',flush=True)
            # Compare the same interval on both layouts. The diagnostic
            # clock above also includes issuer setup and negative probes.
            def ready_panel(port):
                wait(anchor, 'node', '-e', f"fetch('http://127.0.0.1:{port}/').then(r=>process.exit(r.status===200?0:1))")
                print('Seconds application to HTTP 200', scenario, round(time.monotonic()-app_start, 3), flush=True)
            app_start = time.monotonic()
            api = start_api('previous' if scenario == 'browser' else 'backend')
            api_time = wait(api, './main', 'healthcheck')
            if scenario=='browser':
                ready_panel(8080)
            ui = None
            if scenario == 'dev':
                check_image(prefix+'-dev',set())
                ui=run('-d',prefix+'-dev','npm','run','dev','--','--hostname','127.0.0.1',net=net).decode()
                wait(ui,'node','-e',"fetch('http://127.0.0.1:3000/').then(r=>process.exit(r.ok?0:1))")
            elif early:
                pass
            elif current:
                docker('exec', api, 'sh', '-ec', 'test -f /app/web/inventory.html && ! command -v node && test "$(cat /proc/1/comm)" = main')
                csr = docker('exec',api,'openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
                             '-nodes','-keyout','/dev/null','-subj','/CN=csr.example.test','-addext','subjectAltName=DNS:csr.example.test')
                docker('exec','-i',anchor,'sh','-ec','cat >/tmp/request',data=csr+b'\n')
                print('PASS Go PID1, export, no Node')
            else:
                ui = run('-d', '-e', 'API_URL='+('https://localhost:8443' if secure else 'http://localhost:8080'), '-e', 'INTERNAL_BACKEND_URL=http://127.0.0.1:8080',
                         base+'frontend', net=net).decode()
                if measure:
                    ready_panel(3000)
                ui_time = wait(ui, 'node', '-e', "fetch('http://127.0.0.1:3000/').then(r=>process.exit(r.ok?0:1))")
            if secure:
                if not current:
                    docker('cp',str(HERE/'interruption.cjs'),anchor+':/lab/interruption.cjs')
                    docker('exec','-d',anchor,'node','interruption.cjs','legacy')
                    wait(anchor,'node','-e',"require('net').connect(8443,'127.0.0.1',()=>process.exit(0))")
                if mode=='seed':
                    docker('exec',anchor,'sh','-ec','mkdir -p /root/.pki/nssdb; /tools/usr/bin/certutil -N --empty-password -d sql:/root/.pki/nssdb; /tools/usr/bin/certutil -A -d sql:/root/.pki/nssdb -n lab -t C,, -i /managed/leaf/root.crt')
                if mode in ('upgrade','restart'):
                    require(counters()[0]==snapshot_events,'extra TLS signature')
                    run('-v',work_tls+':/tls:ro','-v',saved_tls+':/saved:ro',browser,'diff','-qr','/tls','/saved')
                    print('PASS HTTPS first boot and restart 8443, mode root leaf identical, zero signatures',mode)
            if mode in ('logout','invalidate','issuer'):
                if mode=='issuer':
                    docker('exec',api,'./main','test-issuance')
                else:
                    docker('exec',*node_args,anchor,'node','probe.cjs',mode,CURRENT,'current','oidc')
                docker('stop','-t','15',api)
                docker('rm','-v',api)
                return
            if mode=='diverge':
                for script in ('interruption.cjs','recovery.cjs'):
                    docker('cp',str(HERE/script),anchor+':/lab/'+script)
                before_tls=counters()
                for phase in ('rotate','loss','after'):
                    docker('stop','-t','15',api)
                    docker('rm','-v',api)
                    start=time.monotonic()
                    api=start_api('backend')
                    wait(api,'./main','healthcheck')
                    if phase=='rotate':
                        if scenario==NEW:
                            require(before_tls==counters(),'unexpected TLS reissue on migration')
                            run('-v',work_tls+':/tls:ro','-v',saved_tls+':/saved:ro',browser,'diff','-qr','/tls','/saved')
                            print('PASS migrated TLS pair unchanged, zero extra signatures')
                        docker('exec','-d',anchor,'node','interruption.cjs')
                        wait(anchor,'node','-e',"require('net').connect(9443,'127.0.0.1',()=>process.exit(0))")
                        through_proxy=True
                    try:
                        print(docker('exec',anchor,'node','recovery.cjs',phase,timeout=140).decode(),flush=True)
                    except subprocess.CalledProcessError as e:
                        for line in (e.stdout+e.stderr).decode().splitlines():
                            if re.fullmatch(r'(PASS|FAIL) [a-zA-Z0-9 ,.:/-]+',line):
                                print(line,flush=True)
                        raise RuntimeError('failed recovery probe '+phase) from None
                def stop_test(cid):
                    docker('stop','-t','15',cid)
                    docker('rm','-v',cid)
                stop_test(api)
                for outage in ('503','cut'):
                    docker('exec',anchor,'touch','/tmp/'+outage)
                    start=time.monotonic()
                    api=start_api('backend')
                    wait(api,'./main','healthcheck')
                    docker('exec',anchor,'node','recovery.cjs','offline')
                    stop_test(api)
                    docker('exec',anchor,'rm','/tmp/'+outage)
                    print('PASS cached TLS, login and separate issuer failure',outage,flush=True)
                docker('exec',anchor,'touch','/tmp/site','/tmp/drop')
                for first in (False,True):
                    trial_tls=clone(work_tls,'lost-first' if first else 'lost-renew')
                    if first:
                        run('-v',trial_tls+':/t',browser,'rm','/t/leaf/site.pem','/t/leaf/root.crt')
                    observed=counters()[0]
                    calls=int(docker('exec',anchor,'cat','/tmp/calls'))
                    for attempt in range(2):
                        start=time.monotonic()
                        api=start_api('backend')
                        if first:
                            require(docker('wait',api,timeout=60)==b'1','unconfirmed first start')
                        else:
                            wait(api,'./main','healthcheck')
                            if not attempt:
                                docker('exec',anchor,'node','recovery.cjs','site')
                            else:
                                time.sleep(62)
                                docker('exec',api,'./main','healthcheck')
                            stop_test(api)
                        run('-v',trial_tls+':/t:ro',browser,'test','-s','/t/leaf/site.pem.pending')
                        require(counters()[0]==observed+1 and int(docker('exec',anchor,'cat','/tmp/accepted'))==calls+1
                                and int(docker('exec',anchor,'cat','/tmp/calls'))==calls+1,'second HTTPS signing')
                    print('PASS response lost after successful HTTPS signing, restart, exactly one signature', 'initial' if first else 'renewal',flush=True)
                return
            if scenario=='browser':
                print('Seconds CA and unified server',ca_time,api_time,flush=True)
                stable(CA=issuer,application=api)
            if measure:
                print('Seconds CA API UI', ca_time, api_time, ui_time, flush=True)
                stable(CA=issuer, API=api, UI=ui)
            expected = {'proof':'verified proof', 'audit':'audit issued'}.get(mode)
            try:
                if early:
                    docker('cp',str(HERE/'early.cjs'),anchor+':/lab/early.cjs')
                    docker('exec',anchor,'node','early.cjs','http://localhost:'+('8080' if current else '3000'),mode)
                    print('PASS admin login, ID, serial, status and retained leaf',version,mode)
                else:
                    print(docker('exec', *node_args, anchor, 'node', 'probe.cjs', mode, CURRENT if current else version, 'current' if current and scenario!='dev' else scenario, 'oidc' if migration else 'local', timeout=150).decode(), flush=True)
                require(not expected, 'accepted damaged inventory')
            except subprocess.CalledProcessError as e:
                if expected and e.stderr.decode().startswith('FAIL '+expected+' AssertionError '):
                    print('PASS rejected damaged', mode)
                else:
                    for line in e.stderr.decode().splitlines():
                        if re.fullmatch(r'FAIL [a-zA-Z /0-9]+ (?:probe.cjs:\d+)?', line):
                            print(line, flush=True)
                    raise RuntimeError('browser check failed') from None
            if scenario in ('browser','compare','dev'):
                docker('cp',str(HERE/'scenarios.cjs'),anchor+':/lab/scenarios.cjs')
                with ThreadPoolExecutor(1) as pool:
                    task=pool.submit(docker,'exec',anchor,'node','scenarios.cjs',scenario,os.environ['tree'],CURRENT,timeout=240)
                    if scenario=='browser':
                        while not task.done():
                            if docker('exec',anchor,'sh','-c','if test -f /tmp/swap; then echo swap; fi'):
                                docker('stop','-t','15',api)
                                docker('rm','-v',api)
                                start=time.monotonic()
                                api=start_api('backend')
                                wait(api,'./main','healthcheck')
                                docker('exec',anchor,'touch','/tmp/swapped')
                                break
                            time.sleep(.5)
                    try:
                        print(task.result().decode(),flush=True)
                    except subprocess.CalledProcessError as e:
                        for line in (e.stdout+e.stderr).decode().splitlines():
                            if re.fullmatch(r'(VIEW|PASS|FAIL) [a-zA-Z0-9 ,.:/-]+',line):
                                print(line,flush=True)
                        raise RuntimeError('scenario failed') from None
                if os.environ.get('screenshots') and scenario!='dev':
                    folder=Path(os.environ['screenshots'])/scenario
                    folder.mkdir(parents=True,exist_ok=False)
                    names=['login1280','login320','renew1280','renew320']
                    if scenario=='browser':
                        names+=['conflict320','changed320','back320']
                    for shot in names:
                        png=base64.b64decode(docker('exec',anchor,'base64','/tmp/'+shot+'.png'))
                        require(png.startswith(b'\x89PNG\r\n\x1a\n'), 'invalid screenshot')
                        with (folder/(shot+'.png')).open('xb') as output:
                            output.write(png)
            if secure and not current:
                docker('exec',anchor,'sh','-ec','kill "$(cat /tmp/proxy-pid)"; rm /tmp/proxy-pid')
            for cid in filter(None, (ui, api, None if migration else issuer)):
                docker('stop', '-t', '15', cid)
                require(docker('inspect', '-f', '{{.State.ExitCode}}', cid) != b'137', 'forced shutdown')
                docker('rm', '-v', cid)

        if migration:
            if scenario==NEW:
                run('-i','--user','0','-e','STEP_UI_HOST=localhost','-e','STEP_UI_HTTPS_BIND=127.0.0.1:8443',
                    '-v',managed+':/managed',prefix+'-current-backend','sh','-s','1000:1000',
                    data=(HERE.parents[1]/'scripts/init-tls.sh').read_bytes())
            boot(scenario,initial,'seed')
            if secure:
                docker('exec',active_issuer,'sh','-ec','''
                    cd /home/step/pki
                    step ca certificate localhost retired.crt retired.key --root certs/root_ca.crt --ca-url https://localhost:9000 --provisioner step-ui --provisioner-password-file secrets/provisioner-password
                    step ca revoke --cert retired.crt --key retired.key --root certs/root_ca.crt --ca-url https://localhost:9000
                ''')
                print('PASS 3.3 issued and revoked synthetic leaf',flush=True)
            record=docker('exec',anchor,'node','-e',
                "const r=JSON.parse(require('fs').readFileSync('/tmp/expected')).records[0];console.log(r.id+'/'+r.serial)").decode()
            started=time.monotonic()
            if not early:
                # A disabled destination must preserve its existing synthetic history.
                run('-v',initial[2]+':/inventory',browser,'python3','-c',"""import sqlite3
with sqlite3.connect('file:/inventory/certs.db?mode=rw',uri=True) as db:
    assert db.execute('INSERT INTO alert_history(cert_id,level,cn,serial,not_after,sent_at,results) SELECT id,7,cn,serial,not_after,CURRENT_TIMESTAMP,? FROM certificates LIMIT 1',('fixture',)).rowcount==1
""")
            source_id=identify(initial[2])
            require(counters()[0]>0,'missing independent CA events')
            if not external:
                docker('stop','-t','15',active_issuer)
                offline=clone(initial[0],'offline-ca-backup')
                if secure:
                    ca=official_ca()
                    check_image(ca,{'/home/step'})
                    original=initial[0]
                    initial[0]=clone(offline,'official-working')
                    active_issuer=start_issuer(initial[0],net)
                    run('-v',original+':/old:ro','-v',initial[0]+':/new:ro',browser,'sh','-ec',
                        'for d in pki/config pki/certs pki/secrets; do diff -qr /old/$d /new/$d; for v in old new; do (cd /$v; find "$d" -printf "%p %m %u %g\n" | sort) >/tmp/$v; done; cmp /tmp/old /tmp/new; done')
                    restore_issuer(offline)
                    docker('exec',active_issuer,'sh','-ec','''
                        cd /home/step/pki
                        step certificate verify retired.crt --roots certs/root_ca.crt
                        step ca health --root certs/root_ca.crt --ca-url https://localhost:9000
                        if step ca renew retired.crt retired.key --force --root certs/root_ca.crt --ca-url https://localhost:9000 >/tmp/refusal 2>&1; then exit 1; fi
                        grep -Ei 'revoked|lacked necessary authorization|unauthorized|forbidden' /tmp/refusal
                    ''')
                    print('PASS official CA rejected renewal of 3.3 revoked certificate',flush=True)
                    print('PASS 3.3 CA to official on clone, config certs keys owners permissions unchanged',flush=True)
                else:
                    docker('start',active_issuer)
            saved=copy(initial,'backup')
            saved_login=clone(login,'config-backup')
            if secure:
                tls_id=run('-v',managed+':/managed:ro','-v',initial[1]+':/client:ro','-e','BUNDLED_CA_CONNECTION=/client/connection.json',
                           '-e','STEP_UI_TLS_DIR=/managed','-e','STEP_UI_TLS_HOST=localhost',prefix+'-current-backend','step-ui','tls-id').decode()
                require(re.fullmatch('[a-f0-9]{64}',tls_id),'TLS source identity')
            saved_tls=clone(managed,'tls-backup')
            work_tls=clone(saved_tls,'working-tls')
            snapshot_events=counters()[0]
            baseline=witness('baseline')
            source=clone(initial[2],'source')
            reference=saved[2]
            working=[initial[0],clone(saved[1],'work-client'),empty('destination')]
            login=clone(saved_login,'work-config')
            boot('current',working,'upgrade')
            print('Seconds through first verification',round(time.monotonic()-started,3))
            boot('current',working,'restart')
            if not early:
                sealed=copy(working,'sealed')
                def compare_return(candidate, refusal=None, missing=None, case=''):
                    observed=witness('observed-'+re.sub('[^a-z_]', '-',refusal or 'match')+(missing or '')+case,missing)
                    if missing=='alias':
                        run('-v',observed+':/now',browser,'ln','-f','/now/issuer','/now/access')
                    try:
                        run('-i','-v',saved[2]+':/before:ro','-v',candidate[2]+':/after:ro',
                            '-v',baseline+':/base:ro','-v',observed+':/now:ro',
                            browser,'python3','-','/before','/after','/base','/now',
                            data=(HERE.parents[1]/'scripts/check-return.py').read_bytes())
                    except subprocess.CalledProcessError as e:
                        if missing:
                            require(e.returncode==2 and e.stderr.startswith(b'Stop. Verify '),'wrong evidence error')
                            print('PASS missing evidence classified as input error only',missing,flush=True)
                            return
                        prefix=b'Keep writes stopped. Reconcile with the issuer and access records. Changed '
                        if refusal and e.returncode==1 and e.stderr.startswith(prefix):
                            fields=set(e.stderr[len(prefix):].decode().strip().split(', '))
                            expected=set(refusal.split(','))
                            require(expected==fields if 'unresolved signing' not in expected else expected<=fields,
                                    'wrong return refusal category')
                            print('PASS return refused',refusal,flush=True)
                            return
                        reason=e.stderr.decode().strip()
                        if re.fullmatch(r'(Keep writes stopped|Stop)[., a-zA-Z_]+',reason):
                            print('FAIL',reason,flush=True)
                        raise RuntimeError('return comparison failed') from None
                    require(not refusal and not missing,'unsafe return permitted')
                    print('PASS matching return comparison')
                compare_return(sealed)
                for field in ('issuer','access','alias'):
                    compare_return(sealed,missing=field)
                login=clone(saved_login,'restored-config')
                restored_tls=clone(saved_tls,'restored-tls')
                restored=json.loads(run('-v',login+':/login:ro',browser,'cat','/login/config'))
                require(restored==dict(project=name,root=root,oidc=oidc),'configuration mismatch')
                root=restored['root']
                boot(scenario,copy(saved,'rollback'),'rollback')
                require(counters()[0]==snapshot_events,'issuer changed during return')
                if scenario==NEW:
                    run('-v',restored_tls+':/tls:ro','-v',saved_tls+':/saved:ro',browser,'sh','-ec',
                        'test -s /tls/leaf/site.pem && test -s /tls/leaf/root.crt && diff -qr /tls /saved')
                print('PASS restored panel with same issuer and storage, CA events',counters()[0],'deliveries 0',flush=True)
                if scenario==NEW:
                    for damage,sql,reason in (
                        ('missing-link','DELETE FROM operation_keys WHERE rowid=(SELECT rowid FROM operation_keys LIMIT 1)',b'journal'),
                        ('wrong-link','UPDATE operation_keys AS k SET operation_id=(SELECT id FROM operations WHERE scope=k.scope AND id<>k.operation_id LIMIT 1) WHERE rowid=(SELECT rowid FROM operation_keys LIMIT 1)',b'journal'),
                        ('binding',"UPDATE ca_settings SET root_fingerprint=''",b'binding'),
                        ('grant',"UPDATE admin_sessions SET oidc_refresh='broken' WHERE oidc_refresh<>''",b'settings key'),
                        ('lost-record','DELETE FROM certificates WHERE id=?',b'original certificate'),
                        ('owner',None,b'matching stopped inventory')):
                        source=clone(saved[2],damage)
                        if sql:
                            run('-v',source+':/d',browser,'python3','-c',
                                "import sqlite3,sys; db=sqlite3.connect('/d/certs.db'); assert db.execute(sys.argv[1],sys.argv[2:]).rowcount>0; db.commit()",
                                sql,*([record.split('/')[0]] if '?' in sql else []))
                        reference=clone(source,damage+'-copy')
                        if not sql:
                            run('--user',uid+':'+gid,'-v',reference+':/d',browser,'sh','-ec',
                                'cd /d; cp .step-ui-bootstrap .replacement; mv .replacement .step-ui-bootstrap; '
                                'test "$(stat -c %u:%g:%a .step-ui-bootstrap)" = "$1:644"','verify',uid+':'+gid)
                        source_id=identify(source)
                        boot('current',[initial[0],saved[1],empty(damage+'-out')],'damage')
                    for mode in ('logout','invalidate'):
                        candidate=copy(sealed,mode)
                        boot('current',candidate,mode)
                        changes='admin_sessions,audit activity'
                        if mode=='invalidate':
                            changes+=',admin_users'  # OIDC not-before also advances.
                        compare_return(candidate,changes,case=mode)
                    docker('exec',anchor,'sh','-ec','echo removed >/tmp/groups')
                    compare_return(sealed,'access')
                    docker('exec',anchor,'sh','-ec','printf readers >/tmp/groups')
                    boot('current',copy(sealed,'issuer-only'),'issuer')
                    compare_return(sealed,'issuer')
                    later=copy(sealed,'later')
                    boot('current',later,'diverge')
                    compare_return(later,'admin_users,operations,certificates,unresolved signing,issuer')
            return
        old = scenario == 'transition'
        source = OLD if old else NEW
        boot(source, initial, 'seed', scenario == 'baseline')
        if scenario in ('browser','compare','dev'):
            return
        saved = copy(initial, 'backup')
        boot(source, initial, 'restart')
        restored = copy(saved, 'restore')
        if old:
            docker('exec', anchor, 'cp', '/tmp/expected', '/tmp/old')
            boot(NEW, restored, 'extend')
            boot(NEW, restored, 'restart')
            docker('exec', anchor, 'cp', '/tmp/old', '/tmp/expected')
            boot(OLD, copy(saved, 'rollback'), 'rollback')
        else:
            boot(NEW, restored, 'restore')
            for fault in ('audit', 'proof'):
                damaged = copy(saved, fault)
                run('-i', '-v', damaged[2]+':/inventory', browser, 'python3', '-', fault,
                    data=(HERE/'damage.py').read_bytes())
                boot(NEW, damaged, fault)
            started = time.monotonic()
            proxy = run("-d", prefix+"-caddy").decode()
            for _ in range(30):
                try:
                    docker("exec", proxy, "wget", "-qO-", "http://127.0.0.1/")
                    break
                except subprocess.CalledProcessError:
                    time.sleep(.2)
            else:
                raise RuntimeError("Caddy readiness")
            elapsed = round(time.monotonic()-started, 3)
            print('Caddy standalone seconds', elapsed)
            stable(Caddy=proxy)


if __name__ == '__main__':
    if sys.argv[2] == 'baseline':
        metadata(sys.argv[1])
    try:
        lab(*sys.argv[1:])
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        sys.exit('Isolated command failed. Details withheld to protect test data.')
