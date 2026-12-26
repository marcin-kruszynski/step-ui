"""Run packaged Compose with no ports. All listeners share a loopback-only namespace."""
import json
import resources
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
import time
from policy import require
from kit import tag as local_tag, read

SAFE_ENV=set('''STEP_UI_PROJECT STEP_UI_INSTALL DB_PATH PORT STEPPATH STEP_UI_ORIGIN STEP_UI_ORIGIN_EXPLICIT INITIAL_ADMIN_USERNAME
INITIAL_ADMIN_PASSWORD_FILE CA_URL CA_PUBLIC_URL CA_ROOT_FINGERPRINT PROVISIONER_NAME BUNDLED_CA_CONNECTION
BUNDLED_CA_HOST BUNDLED_CA_KEY_TYPE BUNDLED_CA_MAX_CERT_DAYS STEP_UI_UID STEP_UI_GID STEP_UI_TLS_MODE
STEP_UI_HOST STEP_UI_HTTPS_BIND STEP_UI_PUBLISHED_HTTPS STEP_UI_TLS_KEY_TYPE STEP_UI_TLS_DIR
STEP_UI_TLS_HOST STEP_UI_TLS_CERT_FILE STEP_UI_TLS_KEY_FILE'''.split())

client = '''
import json,ssl,http.cookiejar,urllib.request as u,sys
origin,version,rev=sys.argv[1:]
tls=ssl.create_default_context(cafile='/tmp/root' if origin.startswith('https') else None)
op=u.build_opener(u.HTTPSHandler(context=tls),u.HTTPCookieProcessor(http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(secure_protocols=('https','http')))))
def get(path,body=None):
    return op.open(u.Request(origin+path,body,{'Origin':origin,'Content-Type':'application/json'}),timeout=30).read()
if b'<html' not in get('/'): raise ValueError('panel')
get('/readyz')
if origin.startswith('https'):
    body=sys.stdin.buffer.read()
    bad=u.Request(origin+'/api/auth/login',body,{'Origin':'https://foreign.invalid','Content-Type':'application/json','Forwarded':'proto=https;host=foreign.invalid','X-Forwarded-Host':'foreign.invalid'})
    try:op.open(bad);raise ValueError('CSRF')
    except u.HTTPError as e:assert e.code==403
    r=op.open(u.Request(origin+'/api/auth/login',body,{'Origin':origin,'Content-Type':'application/json'}))
    cookies=r.headers.get('set-cookie').lower()
    assert all(x in cookies for x in ['secure','httponly','samesite=strict'])
    assert 'acme_directory' not in json.loads(get('/api/settings/ca'))
    print('PASS TLS, forged origin + forwarding refused, secure cookies')
else: get('/api/auth/login',sys.stdin.buffer.read())
assert not json.loads(get('/api/alerts/config'))['enabled']
result=json.loads(get('/api/alerts/check',b'{}'))
assert result['destinations_ok']==result['destinations_failed']==0
get('/api/alerts/status')
print('PASS alert check, no deliveries')
v=json.loads(get('/api/version'))
if (v['version'],v['commit'])!=(version,rev): raise ValueError('version')
print('login, panel, API',origin,v['version'],v['commit'])
'''


rotation = '''
import socket,time,hashlib
from pathlib import Path
def connection():
    context=ssl.create_default_context(cafile='/tmp/root')
    with socket.create_connection(('127.0.0.1',8443),timeout=10) as raw:
        with context.wrap_socket(raw,server_hostname='localhost') as s:
            assert ('DNS','localhost') in s.getpeercert()['subjectAltName']
            chain=s.get_verified_chain()
            assert len(chain)>=3 and chain[-1]==ssl.PEM_cert_to_DER_cert(Path('/tmp/root').read_text())
            return hashlib.sha256(s.getpeercert(True)).hexdigest()
original=connection()
if not Path('/tmp/new-fingerprint').exists():
    req=u.Request(origin+'/api/settings/ui-tls',json.dumps({'days':1}).encode(),
                  {'Origin':origin,'Content-Type':'application/json'},method='PUT')
    answer=json.loads(op.open(req,timeout=30).read())
    assert answer['host']=='localhost' and answer['days']==1
    for _ in range(90):
        time.sleep(1)
        fresh=connection()
        if fresh!=original:break
    assert fresh!=original
    assert not json.loads(get('/api/settings/ca'))['ui_tls']['pending']
    Path('/tmp/new-fingerprint').write_text(fresh)
    print('PASS HTTPS localhost verified chain to pinned root, old',original,'new',fresh)
else:
    assert original==Path('/tmp/new-fingerprint').read_text()
    print('PASS new certificate retained after UI recreation',original)
'''


def packaged_choice(kit):
    """The delivered CA choice authenticates its own Compose files and scripts."""
    ca=kit/'install-ca'
    for name in ('docker-compose.ca.yml','scripts/init-step-ca.sh','scripts/issuer.json','files.json','images.json'):
        require((ca/name).is_file(),'missing packaged CA choice '+name)
    require('EXTERNAL_ONLY = False' in (ca/'scripts/preflight.py').read_text(),'packaged CA choice blocks the issuer')
    external=kit/'install'
    require(not (external/'docker-compose.ca.yml').exists() and not (external/'scripts/issuer.json').exists(),
            'issuer material inside external package')
    verify="import sys; sys.path.insert(0,'scripts'); import preflight; preflight.delivered_files()"
    sp.run(['python3','-IB','-c',verify],cwd=ca,check=True,env=dict(PATH=os.environ['PATH']),stdout=sp.DEVNULL)
    with tempfile.TemporaryDirectory() as work:
        damaged=Path(work)/'install-ca'
        shutil.copytree(ca,damaged)
        with (damaged/'docker-compose.ca.yml').open('a') as stream:
            stream.write('\n')
        result=sp.run(['python3','-IB','-c',verify],cwd=damaged,capture_output=True,text=True,
                      env=dict(PATH=os.environ['PATH']))
        require(result.returncode and 'Delivered package file changed: docker-compose.ca.yml' in result.stderr,
                'changed delivered Compose file accepted')
    # One isolated attempt of the unchanged delivered directory. Its own
    # packaged preflight authenticates files.json, renders the delivered
    # Compose files and verifies the packaged image, so a broken delivered
    # installer cannot pass unnoticed. The attempt only reads: an unused
    # project name, no reservation and nothing left behind.
    with tempfile.TemporaryDirectory() as work:
        isolated=Path(work)/'install-ca'
        shutil.copytree(ca,isolated)
        delivered=sorted(p.relative_to(ca).as_posix() for p in ca.rglob('*'))
        require(delivered==sorted(p.relative_to(isolated).as_posix() for p in isolated.rglob('*')) and
                all((isolated/name).read_bytes()==(ca/name).read_bytes() for name in delivered if (ca/name).is_file()),
                'isolated attempt is not the unchanged delivered choice')
        require('FILES_HASH = None' not in (isolated/'scripts/preflight.py').read_text(),
                'delivered choice does not authenticate files.json')
        project='s40'+secrets.token_hex(10)
        env=dict(PATH=os.environ['PATH'], HOME=os.environ['HOME'], TMPDIR=work,
                 COMPOSE_DISABLE_ENV_FILE='1', COMPOSE_PROJECT_NAME=project)
        if os.environ.get('DOCKER_HOST'):
            env['DOCKER_HOST']=os.environ['DOCKER_HOST']
        def owned():
            return [sp.run(['docker',kind,'ls','-aq' if kind=='container' else '-q',
                            '--filter','label=com.docker.compose.project='+project],
                           capture_output=True,text=True,env=env).stdout.split()
                    for kind in ('container','volume','network')]
        require(not any(owned()),'isolated attempt collided with an existing project')
        result=sp.run(['bash','setup.sh','--with-ca','status'],cwd=isolated,env=env,capture_output=True,text=True,timeout=300)
        require(result.returncode==0,'delivered CA choice refused its own package: '+result.stderr.strip()[-200:])
        require(not any(owned()),'isolated attempt created resources')
    print('PASS unchanged delivered CA choice accepted by its own packaged preflight',flush=True)
    print('PASS packaged CA choice authenticates delivered files and refuses a changed one',flush=True)


def test(kit, arch, bundled, tls, key, files=False, mode="", online=None):
    def tag(product, platform):
        return online[0] if online and product=="ui" else local_tag(product,platform)

    proxy=mode.endswith("proxy")
    ml=mode.endswith("ml")
    print("Scenario",mode,flush=True)
    packaged_choice(kit)
    name = 's40'+secrets.token_hex(10)
    print('Testing', name, arch, bundled, tls, key, flush=True)
    uid, gid = os.getuid(), os.getgid()
    if mode=="bundled-auto": uid,gid=12345,12346
    require(uid > 0 and gid > 0,'nonroot lab only')
    env = dict(PATH=os.environ['PATH'], HOME=os.environ['HOME'], TMPDIR=os.environ['HOME'],
               DOCKER_HOST=os.environ['DOCKER_HOST'], COMPOSE_DISABLE_ENV_FILE='1',
               STEP_UI_UID=str(uid), STEP_UI_GID=str(gid), COMPOSE_PROJECT_NAME=name,
               BUNDLED_CA_KEY_TYPE=key,
               STEP_UI_HTTPS_PORT='8443',STEP_UI_PORT='8080', CA_URL='https://step-ca:9000', PROVISIONER_NAME='step-ui',
               INITIAL_ADMIN_USERNAME='operator', INITIAL_ADMIN_PASSWORD_FILE='/login')
    delivered = bundled and online is not None
    baseline = bundled and not tls and not delivered
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)/"installation"
        folder = 'install-ca' if delivered else 'fixture' if baseline else 'install'
        shutil.copytree(kit/folder, root, dirs_exist_ok=True)
        (root/'tls').mkdir(exist_ok=True)
        lock=read(Path('scripts/issuer.json'))
        fixture=root
        if delivered:
            official='smallstep/step-ca:0.31.0@'+lock['index']
            require(read(root/'scripts/issuer.json')==lock,'online issuer lock')
        else:
            # The disposable issuer fixture lives outside the distributed installer.
            for f in ('scripts/issuer.json','scripts/init-step-ca.sh','docker-compose.ca.yml'):
                require(not (root/f).exists(),'issuer material inside external package')
            official='smallstep/step-ca@'+lock[arch]['manifest']
            if not bundled:
                fixture=Path(work)/'isolated-fixture'
                (fixture/'scripts').mkdir(parents=True)
            for f in ('scripts/issuer.json','scripts/init-step-ca.sh'):
                shutil.copyfile(f,fixture/f)
            recipe=Path('docker-compose.ca.yml').read_text().replace('smallstep/step-ca:0.31.0@'+lock['index'],official)
            recipe=recipe.replace('step-ui:local',tag('previous' if baseline else 'ui',arch))
            if not bundled:
                recipe=recipe.replace('./scripts/init-step-ca.sh',str(fixture/'scripts/init-step-ca.sh'))
            else:
                # Only create a source-based rehearsal installation in this temporary directory.
                # The substituted files are deliberately not the delivered ones.
                for f in ('setup.sh','setup.bat','scripts/configure.py'):
                    shutil.copyfile(f,root/f)
                script=root/'scripts/preflight.py'
                text=script.read_text().replace('EXTERNAL_ONLY = True','EXTERNAL_ONLY = False')
                script.write_text('\n'.join('FILES_HASH = None' if line.startswith('FILES_HASH = ') else line
                                             for line in text.splitlines())+'\n')
            (fixture/'docker-compose.ca.yml').write_text(recipe)
        previous=tag('previous',arch)
        if baseline:
            old=read(kit/'previous.provenance.json')['config']
            new=read(kit/'ui.provenance.json')['config']
            require(old!=new,'fixture same config')
        if baseline or delivered:
            del env['COMPOSE_DISABLE_ENV_FILE']
        password = 'S40_LOGIN_'+secrets.token_urlsafe(32)
        protected=[password.encode(),('S40_PRIVATE_'+os.environ['RUN_ID']).encode()]
        (root/'login').write_text(password)
        def run(*cmd, data=None, reject=None,secret=False,reject_code=1):
            r = sp.run(cmd, cwd=root, env=env, input=data, capture_output=True, timeout=300)
            if secret:
                require(r.returncode==0 and len(r.stdout.strip())>=32,'synthetic credential')
                protected.append(r.stdout.strip())
            else:
                require(not any(x in r.stderr or x in r.stdout for x in protected),'lab output leak')
            if reject:
                require(r.returncode==reject_code and reject.encode() in r.stderr,'unexpected refusal '+reject)
                print('Rejected',reject,flush=True)
            elif r.returncode:
                for reason in ('Package image content changed','Cannot verify Compose','unhealthy','did not complete','permission denied','Inventory or CA changed','exited','not found','invalid'):
                    if reason.encode() in r.stderr:
                        print('Lab rejection:',reason,flush=True)
                if cmd[0]=='bash':
                    print(docker('ps','-a','--filter','label='+label,'--format','{{.Names}} {{.Status}}').decode(),flush=True)
                raise RuntimeError('failed '+cmd[0]+' '+cmd[1]+' status '+str(r.returncode))
            return r.stdout.strip()
        def docker(*args, **kw):
            return run('docker',*args,**kw)
        if baseline or delivered:
            isolation=root/'isolation.yml'
            roles = ('step-ui','init-data','step-ca','init-ca')
            platforms = {k:{'platform':'linux/'+arch} for k in roles} if delivered else {}
            isolation.write_text(json.dumps({'services':platforms}))
            wizard="""import sys,argparse
from pathlib import Path
sys.path.insert(0,str(Path('scripts').resolve()))
import configure
args=argparse.Namespace(with_ca=True,https=False,lan=False,loopback=True,override='isolation.yml',validate=True,new=True)
if not configure.configure(Path.cwd(),args):sys.exit(1)
"""
            run('python3','-IB','-c',wizard,data=b'NEW\n'+b'\n'*24)
            wizard_bytes=(root/'.env').read_bytes()
            selected = online[0] if delivered else previous
            require(selected.encode() in wizard_bytes and b'STEP_UI_CA_IMAGE=' not in wizard_bytes,'wizard pins')
            compose_files=['docker-compose.yml','docker-compose.ca.yml','isolation.yml']
            settings=docker('compose','config','--environment').decode().splitlines()
            require('COMPOSE_FILE='+'|'.join(compose_files) in settings and 'COMPOSE_PATH_SEPARATOR=|' in settings,
                    'wizard file list')
            explicit=[arg for f in compose_files for arg in ('-f',f)]
            require(docker('compose','config','--format','json')==
                    docker('compose',*explicit,'config','--format','json'),'wizard order')
            print('PASS Compose order',compose_files,flush=True)
            print('PASS wizard .env',hashlib.sha256(wizard_bytes).hexdigest(),flush=True)
        label = 's40.owner='+name
        for kind in ('container','network','volume'):
            require(not docker(kind,'ls','-aq' if kind=='container' else '-q','--filter','name='+name),'collision')
        resources.reserve(name)
        anchor = docker('run','--pull','never','--network=none','--log-driver=none','--label',label,'-d',
                        '--add-host=step-ca:127.0.0.1','--add-host=step-ui:127.0.0.1',
                        'python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7',
                        'sleep','1800').decode()
        if online:
            # Raw inventory and TLS helper containers must select the same platform as Compose.
            env['DOCKER_DEFAULT_PLATFORM']='linux/'+arch
        def model(with_ca, https, project):
            cmd = ['compose','-p',project,'-f','docker-compose.yml']
            if https:
                cmd += ['-f','docker-compose.https.yml']
            if with_ca:
                cmd += ['-f',str(fixture/'docker-compose.ca.yml')]
            m=json.loads(docker(*cmd,'config','--format','json'))
            roles={'step-ui':'previous' if baseline else 'ui'}
            if with_ca:
                roles.update({'init-data':roles['step-ui'],'init-ca':'ca','step-ca':'ca'})
            if https:
                roles.update({'init-tls':'ui'})
            require(set(m['services'])==set(roles) and m['name']==project,'service set')
            require(set(m.get('volumes',{}))==({'ca-state','ca-client','ca-ui-data','ca-root-key'} if with_ca else set()) |
                    ({'proxy-certs'} if https else set()),'volumes')
            m.pop('networks',None)
            for vol in m.get('volumes',{}).values():
                require(vol['name'].startswith(project+'_'),'foreign volume')
                vol['labels']={'s40.owner':name}
            for service,s in m['services'].items():
                if roles[service]=='ca':
                    require(s['image']==official,'issuer pin')
                    s['image']=official
                else:
                    require(s['image']==tag(roles[service],arch),'wrong image')
                require(set(s)<={'image','volumes','networks','ports','environment','user','restart','depends_on',
                                 'entrypoint','command','healthcheck','tmpfs','read_only','network_mode',
                                 'stop_grace_period','expose'},'unsafe service options')
                settings=s.get('environment',{})
                for k,v in settings.items():
                    if v:
                        require(k in SAFE_ENV and not k.startswith('OIDC_'),'unsafe service environment')
                        if k=='CA_URL':
                            require(v=='https://step-ca:9000','foreign CA')
                for mount in s.get('volumes',[]):
                    src=mount['source']
                    if mount['type']=='bind':
                        require(src in {str(fixture/'scripts/init-step-ca.sh'),str(root/'scripts/init-tls.sh'),
                                str(root/'tls'),str(root/'data')} and Path(src).resolve()==Path(src)
                                and (src==str(root/'data') or mount.get('read_only')),'foreign bind')
                    else:
                        require(mount['type']=='volume' and src in m['volumes'],'foreign storage')
                    if service=='step-ui':
                        require(src not in ('ca-state','ca-root-key'),'issuer keys')
                s.pop('networks',None)
                s.pop('ports',None)
                s.pop('expose',None)
                s.update(network_mode='none' if service.startswith('init-') else 'container:'+anchor,
                         platform='linux/'+arch, restart='no',pull_policy='never',
                         logging={'driver':'none'},labels={'s40.owner':name})
                if service=='step-ui':
                    s['volumes'].append(dict(type='bind',source=str(root/'login'),target='/login',read_only=True))
                    if not with_ca:
                        s['volumes'].append(dict(type='bind',source=str(root/'pw'),target='/pw',read_only=True))
                        s['environment']['PROVISIONER_PASSWORD_FILE']='/pw'
                if service=='init-data':
                    s['command']=[x.replace('$$','$').replace('$','$$') for x in s['command']]
            return m
        switched=False
        def actual(project, model):
            for service,s in model['services'].items():
                ids=docker('ps','-aq','--filter','label='+label,'--filter','label=com.docker.compose.project='+project,
                           '--filter','label=com.docker.compose.service='+service).split()
                require(len(ids)==1,'resource count '+service)
                obj,=json.loads(docker('inspect',ids[0].decode()))
                journal=Path.home()/(s['image']+'.iid')
                if not journal.exists() and service=='step-ui':
                    journal=Path.home()/'peer'/journal.name
                if s['image']==official:
                    image,=json.loads(docker('image','inspect','--platform','linux/'+arch,official))
                    expected=image['Id']
                    pin=lock[arch]
                    canonical = 'smallstep/step-ca@'+official.split('@')[1]
                    require(canonical in image['RepoDigests'] and expected in (pin['manifest'],pin['config'])
                            and image['Architecture']==arch and image['RootFS']['Layers']==pin['layers'],
                            'unverified issuer image')
                    if delivered:
                        expected=lock['index']
                        require(obj['ImageManifestDescriptor']['digest']==pin['manifest'],'runtime issuer manifest')
                elif online and s['image']==online[0]:
                    expected=online[0].split('@')[1]
                    require(online[1].items() <= obj['ImageManifestDescriptor'].items(),'runtime platform manifest')
                else:
                    expected=journal.read_text()
                selected=expected if switched and service=='step-ui' else s['image']
                require(obj['Image']==expected and obj['Config']['Image']==selected and
                        not obj['HostConfig']['PortBindings'] and obj['HostConfig']['NetworkMode']==s['network_mode'],
                        'runtime identity '+service)
                print('Verified',service,expected,flush=True)
        try:
            if mode=='bundled-auto':
                docker('run','--rm','--label',label,'--network','none','--log-driver','none','--pull','never',
                       '--platform','linux/'+arch,'--user','0','-v',str(root/'login')+':/fixture',
                       tag('ui',arch),'sh','-ec','chmod 400 /fixture; chown 12345:12346 /fixture')
            if not bundled:
                for action in ('new','up','pull','configure'):
                    run('bash','setup.sh','--with-ca',action,reject='Bundled issuer blocked')
                require(not (root/'.step-ui-inventory.pending').exists(),'issuer reservation')
                other=model(True,False,name+'ca')
                del other['services']['step-ui']
                if mode in ('external-files','external-signed-files'):
                    ca_service=other['services']['step-ca']
                    ca_service['entrypoint']=['/bin/bash','-ec']
                    ca_service['command']=['touch /tmp/sign-events; exec step-ca /home/step/pki/config/ca.json '
                        '--password-file /home/step/pki/secrets/ca-password '
                        '> >(while IFS= read -r line; do case "$$line" in *"/sign"*) echo sign >>/tmp/sign-events;; esac; done) 2>&1']
                (fixture/'model.json').write_text(json.dumps(other))
                ca=['compose','-p',name+'ca','-f',str(fixture/'model.json')]
                docker(*ca,'up','-d','--wait','--no-build','--pull','never')
                actual(name+'ca',other)
                issuer=docker(*ca,'ps','-q','step-ca').decode()
                (root/'pw').write_bytes(docker('exec',issuer,'cat','/home/step/pki/secrets/provisioner-password',secret=True))
                env['CA_ROOT_FINGERPRINT']=docker('exec',issuer,'step','certificate','fingerprint','/home/step/pki/certs/root_ca.crt').decode()
            if mode=='external-wizard':
                # Only this last override isolates the documented wizard flow.
                for k in ('COMPOSE_DISABLE_ENV_FILE','STEP_UI_PORT','STEP_UI_HTTPS_PORT','CA_URL','PROVISIONER_NAME'):
                    env.pop(k,None)
                pin=env.pop('CA_ROOT_FINGERPRINT')
                base=['services:', '  step-ui:', '    network_mode: container:'+anchor, '    ports: !reset []',
                    '    networks: !reset []', '    platform: linux/'+arch,'    restart: "no"',
                    '    pull_policy: never','    logging: {driver: none}','    labels: {"s40.owner":"'+name+'"}',
                    '    volumes:', '      - ./login:/login:ro']
                override=root/'isolation.yml'
                override.write_text('\n'.join(base)+'\n')
                pw=(root/'pw').read_text().strip()
                def interact(flags,answers):
                    import pty,select,termios
                    master,slave=pty.openpty()
                    attrs=termios.tcgetattr(slave)
                    attrs[3]&=~termios.ECHO
                    termios.tcsetattr(slave,termios.TCSANOW,attrs)
                    stream=b''
                    with sp.Popen(['bash','setup.sh',*flags],cwd=root,env=env,stdin=slave,stdout=slave,stderr=slave,
                                  start_new_session=True) as proc:
                        os.close(slave)
                        try:
                            deadline=time.monotonic()+300
                            while proc.poll() is None:
                                require(time.monotonic()<deadline,'wizard timeout')
                                if not select.select([master],[],[],1)[0]:continue
                                try: block=os.read(master,65536)
                                except OSError:break
                                stream+=block
                                require(not any(x in stream for x in protected),'wizard credential output')
                                if answers and stream.endswith(b': '):
                                    os.write(master,(answers.pop(0)+'\n').encode())
                                    stream=b''
                            require(proc.wait(timeout=10)==0 and not answers,'wizard failure '+str(len(answers)))
                        finally:
                            os.close(master)
                            if proc.poll() is None:proc.terminate()
                answers=['NEW','n','n','3000','https://step-ca:9000',pin,'step-ui',pw,pw,'y']
                interact(["--override","isolation.yml","new"],answers)
                require(read(root/'.step-ui-transport')['mode']=='off','HTTP record')
                if online:
                    actual(name,{'services':{'step-ui':{'image':online[0],'network_mode':'container:'+anchor}}})
                run('bash','setup.sh','stop')
                run('bash','setup.sh','up')
                run('bash','setup.sh','stop')
                require(not docker('volume','ls','-q','--filter','name=^'+name+'_proxy-certs$'),'premature TLS volume')
                override.write_text('\n'.join(base+['  init-tls:', '    image: '+tag('ui',arch),'    network_mode: none','    platform: linux/'+arch,
                    '    logging: {driver: none}','    labels: {"s40.owner":"'+name+'"}',
                    'volumes:', '  proxy-certs:', '    labels: {"s40.owner":"'+name+'"}'])+'\n')
                interact(["--https","configure"],["n","y","localhost","8443","step-ca","","","","","y"])
                require(read(root/'.step-ui-transport')['mode']=='step-ca','HTTPS record')
                docker('compose','cp','step-ui:/managed/leaf/root.crt','root.crt')
                cert=(root/'root.crt').read_bytes()
                require(run('openssl','x509','-in','root.crt','-noout','-fingerprint','-sha256').decode().split('=')[-1].replace(':','').lower()==pin,'root')
                docker('exec','-i',anchor,'sh','-c','cat >/tmp/root',data=cert)
                print(docker('exec','-i',anchor,'python','-c',client+rotation,'https://localhost:8443',
                    (root/'VERSION').read_text().strip(),os.environ['REV'] if os.environ['REV']!='uncommitted' else 'tree:'+os.environ['TREE'],
                    data=json.dumps(dict(username='operator',password=password)).encode()).decode())
                run('bash','setup.sh','stop')
                print('PASS new HTTP, stop up stop, HTTPS configure localhost:8443, root pin and renewal',flush=True)
                return
            if files:
                env.update(STEP_UI_TLS_MODE='files',STEP_UI_TLS_CERT_FILE='server.pem',STEP_UI_TLS_KEY_FILE='server.key')
                def pair(n):
                    run('openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
                        '-x509','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                        '-addext','basicConstraints=critical,CA:FALSE','-keyout',n+'.key','-out',n+'.pem')
                    return [(root/(n+'.'+ext)).read_bytes() for ext in ('pem','key')]
                cert_file,key_file=root/'tls/server.pem',root/'tls/server.key'
                first_cert,first_key=pair('first')
                new_cert,new_key=pair("second")
                cert_file.write_bytes(first_cert)
                key_file.write_bytes(first_key)
                key_file.chmod(0o600)
            elif tls:
                env['STEP_UI_TLS_MODE']='auto' if mode.endswith('auto') else 'step-ca'
                if ml: env['STEP_UI_TLS_KEY_TYPE']='ml-dsa-65'
            if proxy:
                env['STEP_UI_ORIGIN']='https://localhost:8443'
                docker('exec',issuer,'step','ca','certificate','localhost','/tmp/proxy.pem','/tmp/proxy.key','--ca-url','https://localhost:9000','--root','/home/step/pki/certs/root_ca.crt','--provisioner','step-ui','--provisioner-password-file','/home/step/pki/secrets/provisioner-password')
                for n in ('proxy.pem','proxy.key'):
                    b=docker('exec',issuer,'cat','/tmp/'+n,secret=n.endswith('.key'))
                    docker('exec','-i',anchor,'sh','-ec','umask 077; cat > /tmp/'+n,data=b+b'\n')
                docker('exec','-d',anchor,'python','-c',"""import ssl,http.server,http.client
class Proxy(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  c=http.client.HTTPConnection('127.0.0.1',8080,timeout=10)
  c.request(self.command,self.path,self.rfile.read(int(self.headers.get('Content-Length',0))),{**dict(self.headers),'X-Forwarded-Proto':'https'})
  r=c.getresponse()
  self.send_response(r.status)
  for k,v in r.getheaders():
   if k.lower() not in ('connection','transfer-encoding','content-length'):self.send_header(k,v)
  self.end_headers()
  self.wfile.write(r.read())
 do_POST=do_GET
 do_PUT=do_GET
s=http.server.ThreadingHTTPServer(('127.0.0.1',8443),Proxy)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/tmp/proxy.pem','/tmp/proxy.key')
s.socket=ctx.wrap_socket(s.socket,server_side=True)
s.serve_forever()""")
            m=model(bundled,tls,name)
            if not (baseline or delivered):
                env['COMPOSE_FILE']='lab.json'
                path=root/'lab.json'
            def setup(*args, **kw):
                if baseline or delivered:
                    # Only the last wizard file supplies isolation and synthetic inputs.
                    lines=['services:']
                    for service,opts in m['services'].items():
                        lines.append('  '+service+':')
                        lines.extend('    '+k+': !reset []' for k in ('ports','expose','networks'))
                        for k in ('image','network_mode','logging','labels','platform','restart','pull_policy','volumes'):
                            if k in opts:
                                lines.append('    '+k+': !override '+json.dumps(opts[k]))
                    lines.append('volumes: !override '+json.dumps(m['volumes']))
                    isolation.write_text('\n'.join(lines)+'\n')
                    effective=json.loads(docker('compose','config','--format','json'))
                    expected=json.loads(docker('compose','-f','-','config','--format','json',
                                               data=json.dumps(m).encode()))
                    require(effective==expected,'unsafe Compose overlay')
                else:
                    path.write_text(json.dumps(m))
                return run('bash','setup.sh',*args,**kw)
            ui=m['services']['step-ui']
            def state():
                h=hashlib.sha256()
                for f in (root/'.step-ui-inventory',root/'.step-ui-inventory.pending',root/'data/certs.db',root/'data/certs.db-wal'):
                    if f.exists():
                        h.update(f.name.encode()+f.read_bytes())
                return (h.hexdigest(),docker('ps','-aq','--filter','label='+label),
                        docker('volume','ls','-q','--filter','label='+label))
            initial=state()
            if tls:
                for value in ('','/untrusted'):
                    ui['environment']['STEP_UI_TLS_DIR']=value
                    setup('--no-build','new',reject='HTTPS requires STEP_UI_TLS_DIR')
                    require(initial==state() and not (root/'.step-ui-inventory.pending').exists(),'invalid TLS directory write')
                ui['environment']['STEP_UI_TLS_DIR']='/managed'
            if bundled and not (baseline or delivered):
                ui['volumes_from']=['step-ca:ro']
                setup('--no-build','new',reject='Inherited volumes')
                del ui['volumes_from']
                alias=m['volumes']['ca-client']
                original_name=alias['name']
                alias['name']=m['volumes']['ca-state']['name']
                setup('--no-build','new',reject='disjoint CA')
                alias['name']=original_name
                ui['volumes'].append(dict(type='volume',source='ca-state',target='/forbidden'))
                setup('--no-build','new',reject='Private CA storage')
                ui['volumes'].pop()
                require(initial==state(),'issuer disclosure before rejection')
            if not bundled:
                ui['environment']['CA_ROOT_FINGERPRINT']=''
                setup('--no-build','new',reject='Set CA_ROOT_FINGERPRINT')
                require(initial==state(),'changed after empty fingerprint')
                require(not (root/'.step-ui-inventory.pending').exists(),'premature reservation')
                ui['environment']['CA_ROOT_FINGERPRINT']=env['CA_ROOT_FINGERPRINT']
            if mode=='external-auto':
                init=m['services']['init-tls']['environment']
                old=init['STEP_UI_HTTPS_BIND']
                init['STEP_UI_HTTPS_BIND']=ui['environment']['STEP_UI_PUBLISHED_HTTPS']='0.0.0.0:8443'
                init['STEP_UI_HOST']=ui['environment']['STEP_UI_TLS_HOST']='lan.example.test'
                setup('--no-build','new',reject='Select step-ca explicitly')
                init['STEP_UI_HTTPS_BIND']=ui['environment']['STEP_UI_PUBLISHED_HTTPS']=old
                init['STEP_UI_HOST']=ui['environment']['STEP_UI_TLS_HOST']='localhost'
                require(initial==state(),'LAN auto caused writes')
            selected=ui['image']
            ui['image']='invalid:local'
            setup('--no-build','new',reject='Package image mismatch for step-ui')
            require(initial==state(),'changed after image rejection')
            ui['image']=selected
            if files:
                original=cert_file.read_bytes()
                cert_file.write_bytes(new_cert)
                setup('--no-build','new',reject='invalid TLS')
                cert_file.write_bytes(original)
                require(initial==state(),'bad pair caused writes')
                for component in ('step-ui','init-tls'):
                    m['services'][component]['environment']['STEP_UI_TLS_HOST' if component=='step-ui' else 'STEP_UI_HOST']='wrong.example.test'
                setup('--no-build','new',reject='invalid TLS')
                for component in ('step-ui','init-tls'):
                    m['services'][component]['environment']['STEP_UI_TLS_HOST' if component=='step-ui' else 'STEP_UI_HOST']='localhost'
                require(initial==state(),'wrong name caused writes')
                expired=docker('run','--rm','--label',label,'--network','none','--log-driver','none',
                               '--platform','linux/'+arch,'--user',str(uid)+':'+str(gid),
                               '-v',str(root/'tls')+':/pair:ro',tag('ui',arch),'openssl','x509',
                               '-in','/pair/server.pem','-signkey','/pair/server.key',
                               '-not_before','20000101000000Z','-not_after','20000102000000Z')
                cert_file.write_bytes(expired+b'\n')
                setup('--no-build','new',reject='invalid TLS')
                cert_file.write_bytes(original)
                require(initial==state(),'expired pair caused writes')
            setup('--no-build','new')
            def cid(service):
                return docker('compose','ps','-q',service).decode()
            if bundled:
                issuer=cid('step-ca')
            def root_cert():
                return docker('exec',issuer,'cat','/home/step/pki/certs/root_ca.crt')
            cert=root_cert()
            if bundled:
                # The root private key stays in its own volume, outside both services.
                escrow=m['volumes']['ca-root-key']['name']
                require(escrow.startswith(name+'_'),'foreign escrow volume')
                for service in ('step-ui','step-ca'):
                    require(all(v['source']!='ca-root-key' for v in m['services'][service].get('volumes',[])),
                            'escrow exposed to '+service)
                held=docker('run','--rm','--label',label,'--network','none','--log-driver','none','--pull','never',
                            '--platform','linux/'+arch,'--user','0','-v',escrow+':/escrow:ro',official,'sh','-ec',
                            'test "$(stat -c %a /escrow/root_ca_key)" = 400 && test "$(stat -c %a /escrow/root_ca_key-password)" = 400 && '
                            'step crypto key public /escrow/root_ca_key --password-file /escrow/root_ca_key-password | sha256sum')
                served=docker('exec',issuer,'sh','-ec','step crypto key public /home/step/pki/certs/root_ca.crt | sha256sum')
                require(held==served,'escrow does not match the published root')
                print('PASS root key escrow isolated, read-only and matched to the published root',flush=True)
            docker('exec','-i',anchor,'sh','-c','cat >/tmp/root',data=(first_cert+new_cert if files else cert+b'\n'))
            def identity():
                current,=json.loads(docker('inspect',issuer))
                return (current['Id'],current['Image'],current['Mounts'],current['State']['StartedAt'],
                        current['RestartCount'],root_cert(),
                        docker('exec',issuer,'sha256sum','/home/step/pki/config/ca.json',
                               '/home/step/pki/secrets/intermediate_ca_key'),
                        docker('exec',issuer,'sh','-ec','test ! -e /home/step/pki/secrets/root_ca_key && echo absent'))
            def proxy_identity():
                proxy,=json.loads(docker('inspect',docker('compose','ps','-aq','step-ui').decode()))
                state=proxy['State']
                require(proxy['RestartCount']==0,'proxy restart')
                return proxy['Id'],proxy['Image'],state['Pid'],state['StartedAt'],proxy['RestartCount']
            rotate=tls and not files and not ml
            if rotate:
                proxy_before=proxy_identity()
            def probe():
                actual(name,m)
                app=cid('step-ui')
                require(docker('exec',app,'id','-u').decode()==str(uid),'uid')
                docker('exec',app,'sh','-ec','cd / && sha256sum -c runtime.files && ! command -v node')
                docker('exec',issuer,'sh','-ec','step-ca version | grep 0.31.0 && step version | grep 0.31.1')
                machine=docker('exec',app,'uname','-m').decode()
                require(machine==dict(amd64='x86_64',arm64='aarch64')[arch],'runtime architecture')
                require(docker('exec',issuer,'uname','-m').decode()==machine,'CA architecture')
                print(machine,docker('exec',app,'sh','-ec',f'test $(id -u) = {uid} && ! command -v node && test -s data/certs.db && step version && openssl version').decode())
                if ml:
                    source=Path('tests/ci/handshake.go').resolve()
                    print(docker('run','--rm','--label',label,'--network','container:'+anchor,'--log-driver','none',
                         '--user',str(os.getuid())+':'+str(os.getgid()),'-e','GOCACHE=/tmp/cache','-e','GOPROXY=off','-i','-v',str(source)+':/handshake.go:ro',
                         'golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e',
                         'go','run','/handshake.go',data=cert).decode(),flush=True)
                    return
                print(docker('exec','-i',anchor,'python','-c',client+rotation if rotate else client,
                             'https://localhost:8443' if tls or proxy else 'http://localhost:8080',
                             (root/'VERSION').read_text().strip(),os.environ['REV'] if os.environ['REV']!='uncommitted' else 'tree:'+os.environ['TREE'],
                             data=json.dumps(dict(username='operator',password=password)).encode()).decode())
            if rotate or files:
                # The same established TCP/TLS socket must remain usable across reloads.
                docker('exec','-d',anchor,'python','-c',"""import http.client,ssl,time,pathlib,hashlib
c=http.client.HTTPSConnection('localhost',8443,timeout=10,context=ssl.create_default_context(cafile='/tmp/root'))
c.connect()
original=c.sock
def verify():
    c.request('GET','/readyz')
    r=c.getresponse()
    r.read()
    assert r.status==200 and original is c.sock
verify()
pathlib.Path('/tmp/live').write_text(hashlib.sha256(original.getpeercert(True)).hexdigest())
for _ in range(240):
    verify()
    if pathlib.Path('/tmp/finish').exists():
        verify()
        pathlib.Path('/tmp/survived').touch()
        break
    time.sleep(1)""")
                for _ in range(15):
                    if docker('exec',anchor,'sh','-c','if test -s /tmp/live; then echo ready; fi'): break
                    time.sleep(1)
                established=docker('exec',anchor,'cat','/tmp/live')
            probe()
            if delivered:
                saved = identity()
                binding = state()[0]
                overlay = isolation.read_bytes()
                setup('stop')
                require(not cid('step-ui') and not cid('step-ca'),'online stack still running')
                docker('compose','start','step-ca')
                for _ in range(90):
                    if docker('inspect','--format','{{.State.Health.Status}}',issuer)==b'healthy':
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError('existing online issuer did not become healthy')
                started = identity()
                require(not cid('step-ui') and cid('step-ca')==issuer and started[:3]==saved[:3]
                        and started[3]!=saved[3] and started[4:]==saved[4:],'issuer changed on restart')
                require(b'Verified restart project' in setup('doctor'),'online doctor')
                setup('--no-build','up')
                require(identity()==started and state()[0]==binding and isolation.read_bytes()==overlay
                        and (root/'.env').read_bytes()==wizard_bytes,'online project changed')
                probe()
                print('PASS online lab-ca HTTP stop, existing CA start, doctor, up, login',arch,
                      online[1]['digest'],lock[arch]['manifest'],flush=True)
                return
            if files:
                def fingerprint():
                    return docker('exec',anchor,'python','-c',"""import socket, ssl, hashlib
ctx=ssl.create_default_context(cafile='/tmp/root')
with ctx.wrap_socket(socket.create_connection(('127.0.0.1',8443)),server_hostname='localhost') as s:
    print(hashlib.sha256(s.getpeercert(True)).hexdigest())""")
                first_id=proxy_identity()
                old=fingerprint()

                cert_file.write_bytes(new_cert)
                time.sleep(35)
                require(docker('inspect','-f','{{.State.Health.Status}}',cid('step-ui'))==b'healthy','active healthcheck')
                docker('exec',cid('step-ui'),'./main','healthcheck')
                require(fingerprint()==old==established,'mixed TLS pair')
                docker('exec',anchor,'python','-c',"""import ssl,json,urllib.request
state=json.load(urllib.request.urlopen('https://localhost:8443/health',context=ssl.create_default_context(cafile='/tmp/root')))['ui_tls']
assert state['files'] and state['not_after'] and 'rejected' in state['error'] and not state['can_edit']""")
                print('PASS files health and read-only warning after 35 seconds',flush=True)
                key_file.unlink()
                key_file.write_bytes(new_key)
                key_file.chmod(0o600)
                for _ in range(20):
                    time.sleep(1)
                    fresh=fingerprint()
                    if fresh!=old:
                        break
                require(fresh!=old and first_id==proxy_identity(),'file reload')
                print('PASS two-step file rotation, verified name, chain and unchanged PID',old,fresh)
            if rotate or files:
                docker('exec',anchor,'touch','/tmp/finish')
                docker('exec',anchor,'sh','-ec','for n in 1 2 3 4 5; do if test -f /tmp/survived; then exit 0; fi; sleep 1; done; exit 1')
                if rotate:
                    require(proxy_before==proxy_identity() and established!=docker('exec',anchor,'cat','/tmp/new-fingerprint'),'managed rotation')
                print('PASS established TLS connection survived replacement, same PID',flush=True)
            if rotate and bundled:
                require(proxy_before==proxy_identity(),'proxy changed during rotation')
                print('PASS HTTPS same container, image, PID, start, no restarts',proxy_before,flush=True)
                # The actual installer must reject the wrong key before any init
                # service, retirement or change to the issuer or its volumes.
                def stopped_state():
                    mounts=[]
                    for key,v in m['volumes'].items():
                        require(v['name'].startswith(name+'_'),'foreign volume')
                        mounts.extend(['--mount','type=volume,source='+v['name']+',target=/check/'+key+',readonly,volume-nocopy'])
                    digest=docker('run','--rm','--pull','never','--network','none','--log-driver','none',
                                  '--platform','linux/'+arch,'--label',label,*mounts,previous,'sh','-ec',
                                  'cd /check; find . -type f -exec sha256sum {} + | sort; find . -exec stat -c "%n %a %u %g" {} + | sort')
                    ids=docker('ps','-aq','--filter','label='+label).split()
                    services=docker('inspect','-f','{{.Id}} {{.State.Status}} {{.State.StartedAt}} {{.RestartCount}}',*ids)
                    return services,state(),identity(),proxy_identity(),digest,[(f.name,f.read_bytes()) for f in root.glob('.env*')]
                docker('compose','stop','step-ui')
                stopped=stopped_state()
                ui['environment']['SETTINGS_KEY_FILE']='/login'
                setup('--','config','--quiet')
                setup('--','up',reject='Only Compose diagnostics',reject_code=2)
                require(stopped_state()==stopped,'raw launcher changed services before refusal')
                print('PASS package raw up refused with wrong key, services CA TLS client data unchanged',flush=True)
                setup('--no-build','up',reject='settings key')
                require(stopped_state()==stopped,'write before refusal')
                ui['environment']['SETTINGS_KEY_FILE']=''
                require(b'Verified restart project' in setup('doctor') and stopped_state()==stopped,'doctor changed state')
                docker('compose','start','--wait','step-ui')
                print('PASS package launcher wrong key refused before writes, doctor verified, CA client TLS and inventory unchanged',flush=True)
            if tls and not files and not bundled and not ml:
                verify="""import socket, ssl, hashlib
ctx=ssl.create_default_context(cafile='/tmp/root')
with ctx.wrap_socket(socket.create_connection(('127.0.0.1',8443)),server_hostname='localhost') as s:
    print(hashlib.sha256(s.getpeercert(True)).hexdigest())"""
                old=docker('exec',anchor,'python','-c',verify)
                docker('stop',issuer)
                try:
                    docker('compose','stop','step-ui')
                    setup('--no-build','up')
                    require(old==docker('exec',anchor,'python','-c',verify),'offline leaf changed')
                    print(docker('exec','-i',anchor,'python','-c',client+"\nassert json.loads(get('/health'))['ca_available'] is False",
                           'https://localhost:8443',(root/'VERSION').read_text().strip(),os.environ['REV'] if os.environ['REV']!='uncommitted' else 'tree:'+os.environ['TREE'],
                           data=json.dumps(dict(username='operator',password=password)).encode()).decode())
                    print('PASS same TLS identity and login while CA down',old,flush=True)
                finally:
                    docker('start',issuer)
                for _ in range(60):
                    if docker('inspect','--format','{{.State.Health.Status}}',issuer)==b'healthy':break
                    time.sleep(1)
            if mode=='bundled-auto':
                setup('status')
                docker('compose','stop','step-ui')
                setup('doctor')
                setup('--no-build','up')
                print('PASS UID 12345 GID 12346 status doctor up')
            setup('test-issuance')
            if bundled:
                # Read only the disposable provisioner credential, never a signing key.
                docker('exec',issuer,'cat','/home/step/pki/secrets/provisioner-password',secret=True)
            for archive in kit.rglob('*'):
                if archive.is_file():
                    with archive.open('rb') as stream:
                        tail=b''
                        for block in iter(lambda:stream.read(1024*1024),b''):
                            require(not any(x in tail+block for x in protected),'credential in kit')
                            tail=block[-256:]
            for log in Path.home().glob('*.log'):
                data=log.read_bytes()
                require(not any(x in data for x in protected),'credential in logs')
            before=cid('step-ui')
            first,=json.loads(docker('inspect',before))
            fixed=identity()
            binding=state()[0] if bundled else None
            if baseline:
                # Swap only the private tag, never a shared image or any data.
                helper=previous
                good=(Path.home()/(helper+'.iid')).read_text()
                wrong=(Path.home()/(tag('ui',arch)+'.iid')).read_text()
                def current():
                    return docker('image','inspect','--format','{{.Id}}',helper).decode()
                def inventory():
                    return docker('exec',before,'sh','-ec',
                                  'cd /app/data && sha256sum certs.db && for f in certs.db-wal certs.db-journal; do if test -f "$f"; then sha256sum "$f"; fi; done')
                require(current()==good and good!=wrong and (root/'.step-ui-inventory').is_file(),
                        'helper ownership or existing inventory')
                saved=state(),inventory(),identity()
                start=time.time_ns()
                docker('image','tag',wrong,helper)
                try:
                    require(current()==wrong,'helper swap')
                    for command in [('status',),('--no-build','up')]:
                        setup(*command,reject='Package image content changed for')
                    require(saved==(state(),inventory(),identity()),'state changed on helper refusal')
                    def stamp(ns):
                        return '%d.%09d'%divmod(ns,10**9)
                    events=docker('events','--since',stamp(start),'--until',stamp(time.time_ns()),
                                  '--filter','type=container','--filter','event=create',
                                  '--filter','label=io.step-ui.run='+os.environ['RUN_ID'],
                                  '--format','{{.Actor.Attributes.image}}').decode().splitlines()
                    require(not set(events).intersection((helper,wrong,good,tag('ui',arch))),
                            'unexpected helper creation')
                    print('PASS status and up rejected replaced helper before creation, inventory and CA unchanged',flush=True)
                finally:
                    require(current()==wrong,'lost helper ownership')
                    docker('image','tag',good,helper)
                    require(current()==good,'helper restoration')
                source=root/'images.json'
                peer=Path.home()/'peer/control/install/images.json'
                target=peer if peer.exists() else kit/'install/images.json'
                if peer.exists():
                    require(read(source)['run']!=read(target)['run'],'same run')
                def switch(mapping,**options):
                    if options.get('reject'):
                        digest=hashlib.sha256(mapping.read_bytes()).hexdigest()
                    else:
                        folder='fixture' if mapping==source else 'install'
                        material=peer.parent.parent if mapping==peer else kit
                        relative=folder+'/images.json'
                        if (material/'transfer').is_file():
                            digest=read(material/'transfer')['files'][relative]
                        else:
                            entries={line[66:]:line[:64] for line in
                                     (material.parent/'SHA256SUMS').read_text().splitlines()}
                            digest=entries['./'+arch+'/'+relative]
                    return run('python3','-IB','scripts/switch-ui.py',str(mapping),digest,**options).decode()
                bad=root/'incompatible.json'
                incompatible=read(target)
                incompatible['compat']['ca']='incompatible'
                bad.write_text(json.dumps(incompatible))
                unchanged=state(),inventory(),identity(),(root/'.env').read_bytes()
                switch(bad,reject='Incompatible issuer or inventory')
                require(unchanged==(state(),inventory(),identity(),(root/'.env').read_bytes()),'incompatible write')
                original=source.read_bytes()
                changed=read(source)
                changed['compat']['ca']='incompatible'
                try:
                    source.write_text(json.dumps(changed,sort_keys=True,indent=2)+'\n')
                    switch(target,reject='Original package mapping changed')
                    require(unchanged==(state(),inventory(),identity(),(root/'.env').read_bytes()),'compat write')
                finally:
                    source.write_bytes(original)
                ref=read(target)['images']['ui'][0]
                journal=Path.home()/'peer' if peer.exists() else Path.home()
                target_id=(journal/(ref+'.iid')).read_text()
                wrong=good
                def target_current():
                    return docker('image','inspect','--format','{{.Id}}',ref).decode()
                require(target_current()==target_id and target_id!=wrong,'target ownership')
                holder=docker('create','--network=none','--log-driver=none','--label',label,
                              '--platform','linux/'+arch,target_id).decode()
                # Move only the private tag, immediately after the real verification.
                race="""import sys,runpy,subprocess
sys.path.insert(0,'scripts')
import preflight
ref,good,wrong=sys.argv[3:]
del sys.argv[3:]
verify=preflight.verified_id
def move(role,service,binding=None,arch=None):
    image=verify(role,service,binding,arch)
    if binding and role=='ui' and binding[0]==ref and image==good:
        subprocess.run(['docker','image','tag',wrong,ref],check=True)
    return image
preflight.verified_id=move
runpy.run_path('scripts/switch-ui.py',run_name='__main__')
"""
                try:
                    run('python3','-IB','-c',race,str(target),hashlib.sha256(target.read_bytes()).hexdigest(),
                        ref,target_id,wrong,reject='Target reference changed')
                    require(target_current()==wrong and cid('step-ui')==before,'target race')
                finally:
                    require(target_current() in (target_id,wrong),'lost target ownership')
                    docker('image','tag',target_id,ref)
                    require(target_current()==target_id,'target restoration')
                    docker('rm',holder)
                require(unchanged==(state(),inventory(),identity(),(root/'.env').read_bytes()),'target race write')
                print('PASS replaced UI reference refused before recreation, data and issuer unchanged',flush=True)
                # Only record the verified result for subsequent inspection.
                ui['image']=switch(target)
                switched=True
                require(ui['image']==read(target)['images']['ui'][0],'wrong UI selection')
                print('Selected verified UI',read(source)['run'],read(target)['run'],flush=True)
            else:
                ui['environment']['INITIAL_ADMIN_USERNAME']=''
                ui['environment']['INITIAL_ADMIN_PASSWORD_FILE']=''
                path.write_text(json.dumps(m))
                docker('compose','up','-d','--no-deps','--force-recreate','--no-build','--pull','never','--wait','step-ui')
            second,=json.loads(docker('inspect',docker('compose','ps','-aq','step-ui').decode()))
            require(before!=cid('step-ui') and fixed==identity(),'issuer changed')
            require(first['Mounts']==second['Mounts'] or sorted(str(x) for x in first['Mounts'])==
                    sorted(str(x) for x in second['Mounts']),'inventory mounts')
            if baseline:
                require(first['Image']!=second['Image'] and binding==state()[0],'UI replacement')
                print('UI update',first['Image'],second['Image'],'same CA ID, key, mounts and binding')
            probe()
            if files:
                require(fingerprint()==fresh,'files changed across restart')
                print('PASS supplied certificate persisted')
            if baseline:
                require((root/'.env').read_bytes()==wizard_bytes,'wizard changed')
                ui['image']=switch(source)
                restored,=json.loads(docker('inspect',docker('compose','ps','-aq','step-ui').decode()))
                require(restored['Image']==first['Image'] and fixed==identity() and binding==state()[0]
                        and sorted(map(str,first['Mounts']))==sorted(map(str,restored['Mounts']))
                        and (root/'.env').read_bytes()==wizard_bytes,'rollback')
                probe()
                print('PASS rollback, same .env, keys, data binding, mounts, issuer start time and restart count')
            if mode=='external-https':
                # Save a preference above the isolated issuer's maximum. A fresh
                # leaf remains active on refusal. On recovery only a confirmed
                # policy refusal permits a second request for the default.
                def renewal_check(program):
                    print(docker('exec','-i',anchor,'python','-c',client+program,
                          'https://localhost:8443',(root/'VERSION').read_text().strip(),
                          os.environ['REV'] if os.environ['REV']!='uncommitted' else 'tree:'+os.environ['TREE'],
                          data=json.dumps(dict(username='operator',password=password)).encode()).decode(),flush=True)
                renewal_check("""
import time
op.open(u.Request(origin+'/api/settings/ui-tls',json.dumps({'days':3650}).encode(),
                  {'Origin':origin,'Content-Type':'application/json'},method='PUT'),timeout=30).read()
for _ in range(60):
    state=json.loads(get('/api/settings/ca'))['ui_tls']
    if state.get('error'):break
    time.sleep(1)
assert 'rejected' in state['error'] and not state['stopped'] and not state['used_default']
visible=json.loads(get('/health'))['renewal']
assert visible['error'].startswith('Renewal failed.') and not visible['used_default']
assert '3650' not in str(visible) and 'days' not in visible and 'max_days' not in visible
print('PASS genuine validity refusal, public failure with policy withheld')""")
                require(old==docker('exec',anchor,'python','-c',verify),'refused validity changed live cert')
                # Build a short-lived, correctly signed identity inside the synthetic issuer.
                # No CA key ever leaves its isolated volume.
                docker('compose','stop','step-ui')
                past=[time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(time.time()-offset)) for offset in (10,-8)]
                expired=docker('exec',issuer,'sh','-ec',"""
                    cd /home/step/pki
                    umask 077
                    step certificate create localhost /tmp/past.crt /tmp/past.key --profile leaf --kty EC --curve P-384 \
                      --san localhost --not-before "$1" --not-after "$2" --ca certs/intermediate_ca.crt \
                      --ca-key secrets/intermediate_ca_key --ca-password-file secrets/ca-password --no-password --insecure
                    cat /tmp/past.crt certs/intermediate_ca.crt /tmp/past.key
                    rm /tmp/past.crt /tmp/past.key
                """,'sh',*past,secret=True)
                time.sleep(10)
                storage=m['volumes']['proxy-certs']['name']
                require(storage.startswith(name+'_'),'foreign TLS volume')
                docker('run','--rm','-i','--label',label,'--network','none','--log-driver','none','--pull','never',
                       '--platform','linux/'+arch,'--user',str(uid)+':'+str(gid),'-v',storage+':/managed',
                       tag('ui',arch),'sh','-ec','umask 077; cat >/managed/leaf/site.pem; ! openssl x509 -in /managed/leaf/site.pem -checkend 0 -noout',
                       data=expired+b'\n')
                setup('doctor')
                setup('--no-build','up')
                recovered=docker('exec',anchor,'python','-c',verify)
                require(recovered!=old and identity()==fixed,'expired identity recovery')
                docker('exec',cid('step-ui'),'./main','healthcheck')
                renewal_check("""
state=json.loads(get('/api/settings/ca'))['ui_tls']
visible=json.loads(get('/health'))['renewal']
assert state['used_default'] and state['days']==3650 and not state.get('error')
assert visible['used_default'] and visible['not_after']==state['not_after']
assert not visible['error'] and not visible['stopped'] and not visible['pending']
assert 'days' not in visible and 'max_days' not in visible
print('PASS confirmed default validity success and expiry via public refresh')""")
                print('PASS expired managed leaf, verified issuer and new trusted handshake after restart',recovered,flush=True)
            if mode in ('external-files','external-signed-files'):
                docker('compose','stop','step-ui')
                fixed_ui=docker('inspect','-f','{{.Image}}',docker('compose','ps','-aq','step-ui').decode()).decode()
                cert_file.unlink()
                key_file.unlink()
                for service in ('step-ui','init-tls'):
                    m['services'][service]['environment']['STEP_UI_TLS_MODE']='auto'
                setup('--no-build','up',reject='invalid TLS')
                def count():
                    return int(docker('exec',issuer,'sh','-ec','wc -l </tmp/sign-events'))
                def select_mode(target):
                    for service in ('step-ui','init-tls'):
                        m['services'][service]['environment']['STEP_UI_TLS_MODE']=target
                    path.write_text(json.dumps(m))
                def interrupt(target,point):
                    # Only this lab launcher sees the gate. Stop its private process
                    # group while the real initializer or the ready UI has finished.
                    import signal
                    gate=Path(work)/('gate-'+target+'-'+point)
                    gate.mkdir()
                    tool='docker' if point=='mode' else 'python3'
                    actual=shutil.which(tool,path=env['PATH'])
                    require(actual and Path(actual).is_absolute(),'missing gate executable')
                    script=gate/tool
                    predicate='[ "$1 $2" = "compose up" ]' if point=='mode' else '[ "$2 $3" = "scripts/preflight.py record" ]'
                    init=actual+' compose run --rm --no-deps --pull never -T init-tls' if point=='mode' else ':'
                    script.write_text('#!/bin/sh\nset -e\nif '+predicate+'; then\n'+init+'\ntouch .paused\nexec sleep 240\nfi\nexec '+actual+' "$@"\n')
                    script.chmod(0o700)
                    marker=root/'.paused'
                    with sp.Popen(['bash','setup.sh','--no-build','up'],cwd=root,env=env|dict(PATH=str(gate)+':'+env['PATH']),
                                  stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.PIPE,start_new_session=True) as proc:
                        try:
                            deadline=time.monotonic()+210
                            while not marker.exists() and proc.poll() is None and time.monotonic()<deadline:
                                time.sleep(.2)
                            require(marker.exists() and proc.poll() is None,'interruption gate '+target+' '+point)
                        finally:
                            if proc.poll() is None:
                                os.killpg(proc.pid,signal.SIGKILL)
                            _,err=proc.communicate(timeout=10)
                            require(not any(x in err for x in protected),'interruption output')
                    require(proc.returncode==-signal.SIGKILL,'launcher not killed')
                    marker.unlink()
                    record=read(root/'.step-ui-transport')
                    require(record['mode']!=target and record['switch']['choice']['target']==target,'unrecorded transition')
                    volume=m['volumes']['proxy-certs']['name']
                    require(volume.startswith(name+'_'),'foreign TLS state')
                    observed=docker('run','--rm','--label',label,'--network','none','--log-driver','none','--pull','never',
                       '--platform','linux/'+arch,'--user',str(uid)+':'+str(gid),'-v',volume+':/managed:ro',
                       tag('ui',arch),'cat','/managed/mode').decode()
                    require(observed==target,'interruption before mode commit')
                    print('PASS killed launcher after mode, before record',target,point,'issuer count',count(),flush=True)
                def kill_signer(after):
                    # Gate only this process's CLI. Leave the packaged UI,
                    # issuer, network and persistent volumes unchanged.
                    gate=Path(work)/'gate-step'
                    gate.mkdir()
                    cli=gate/'step'
                    cli.write_text("""#!/bin/sh
set -eu
if [ "$1 $2" = "ca token" ] && [ "$GATE" = before ]; then
    test -s /managed/leaf/root.crt
    test ! -e /managed/leaf/site.pem.pending
elif [ "$1 $2" = "ca certificate" ] && [ "$GATE" = after ]; then
    /usr/local/bin/step "$@"
    test -s /managed/leaf/site.pem.pending
else
    exec /usr/local/bin/step "$@"
fi
touch /tmp/paused
exec sleep 180
""")
                    cli.chmod(0o755)
                    cid_gate=docker('compose','run','-d','--no-deps','--pull','never','-T',
                        '-e','PATH=/gate:/usr/local/bin:/usr/bin:/bin','-e','GATE='+('after' if after else 'before'),
                        '-v',str(gate)+':/gate:ro','step-ui').decode()
                    obj,=json.loads(docker('inspect',cid_gate))
                    require(obj['Config']['Labels']['s40.owner']==name and obj['Image']==fixed_ui,'foreign gate')
                    docker('exec',cid_gate,'sh','-ec','for i in $(seq 1 100); do if test -f /tmp/paused; then exit 0; fi; sleep 1; done; exit 1')
                    docker('kill','--signal','KILL',cid_gate)
                    require(docker('wait',cid_gate)==b'137','signer not killed')
                    docker('rm',cid_gate)
                def resume(target,delta,trust):
                    base=count()
                    select_mode(target)
                    interrupt(target,'mode')
                    require(count()==base,'signature before server')
                    journal=root/'.step-ui-transport'
                    saved=journal.read_bytes()
                    for damage in ('missing','foreign'):
                        broken=json.loads(saved)
                        if damage=='missing':
                            del broken['switch']
                        else:
                            broken['switch']['choice']['object']='0:0'
                        journal.write_text(json.dumps(broken))
                        setup('doctor',reject='Restore the saved HTTPS mode' if damage=='missing' else 'Restore the exact pending TLS switch')
                        require(read(journal)==broken and count()==base,'damaged journal accepted')
                        journal.write_bytes(saved)
                    if target=='step-ca':
                        volume=m['volumes']['proxy-certs']['name']
                        def marker(command,data=None):
                            docker('run','--rm','-i','--label',label,'--network','none','--log-driver','none','--pull','never',
                                   '--platform','linux/'+arch,'--user',str(uid)+':'+str(gid),'-v',volume+':/managed',
                                   tag('ui',arch),'sh','-ec','cd /managed/leaf; '+command,'sh',name,data=data)
                        marker('set -C; echo "$1" >site.pem.pending')
                        setup('--no-build','up',reject='Cannot verify Compose')
                        require(count()==base and journal.read_bytes()==saved,'uncertain signature retried')
                        marker('test "$(cat site.pem.pending)" = "$1"; rm site.pem.pending')
                        print('PASS no signature after unconfirmed response during switch',flush=True)
                        select_mode('auto')
                        setup('doctor',reject='Restore the exact pending TLS switch')
                        select_mode(target)
                    else:
                        cert_file.write_bytes(first_cert)
                        key_file.write_bytes(first_key)
                        setup('doctor',reject='Restore the exact pending TLS switch')
                        cert_file.write_bytes(new_cert)
                        key_file.write_bytes(new_key)
                    require(saved==(root/'.step-ui-transport').read_bytes() and count()==base,'altered transition')
                    setup('doctor')
                    if target=='step-ca':
                        after=mode=='external-signed-files'
                        # A partial atomic root write may only match a prefix
                        # of the live pinned PEM. A foreign file must stop up.
                        marker('umask 077; echo untrusted >../.issue/root.tmp')
                        setup('--no-build','up',reject='restore the matching managed TLS identity')
                        marker('printf %s -----BEGIN >../.issue/root.tmp')
                        setup('doctor')
                        kill_signer(after)
                        require(count()==base+int(after) and journal.read_bytes()==saved,'unexpected CA counter')
                        if after:
                            marker('test -s root.crt; test -s site.pem.pending; test ! -e site.pem; test ../.issue/spent -ef ../mode')
                            for args in (['doctor'],['--no-build','up']):
                                setup(*args,reject='Cannot verify Compose')
                            # Even removal of all post-sign leaf evidence must
                            # not reinstate the original one-shot permission.
                            marker('mv site.pem.pending ../.issue/held-pending')
                            for args in (['doctor'],['--no-build','up']):
                                setup(*args,reject='Cannot verify Compose')
                            marker('mv ../.issue/held-pending site.pem.pending')
                            require(count()==base+1 and journal.read_bytes()==saved and identity()==fixed,'second signature')
                            print('PASS SIGKILL after actual signing, pending then missing pending, doctor and up refused, signing delta 1',flush=True)
                            return
                        marker('test -s root.crt; test ! -e site.pem.pending; test ! -e site.pem; test ../.issue/ready -ef ../mode')
                        marker('echo foreign >root.crt')
                        setup('doctor',reject='restore the matching managed TLS identity')
                        marker('cat >root.crt; mv ../.issue/ready ../.issue/original; cp ../mode ../.issue/ready',cert+b'\n')
                        setup('--no-build','up',reject='Cannot verify Compose')
                        marker('mv ../.issue/original ../.issue/ready')
                        setup('doctor')
                        require(count()==base and journal.read_bytes()==saved,'premature issuance')
                        print('PASS SIGKILL after pinned root before reservation, staged prefix, foreign root and copied permit refused, doctor signing delta 0',flush=True)
                    interrupt(target,'record')
                    require(count()==base+delta,'unexpected signature count')
                    docker('exec','-i',anchor,'sh','-ec','cat >/tmp/root',data=trust+b'\n')
                    active=fingerprint()
                    docker('compose','stop','step-ui')
                    setup('doctor')
                    setup('--no-build','up')
                    require(count()==base+delta and fingerprint()==active and identity()==fixed,'second signature or changed identity')
                    final=read(root/'.step-ui-transport')
                    require(final['mode']==target and 'switch' not in final,'transition not committed')
                    docker('exec',cid('step-ui'),'./main','healthcheck')
                    print('PASS interrupted switch doctor restart',target,'issuer signing delta',delta,'same leaf',active,flush=True)
                resume('step-ca',1,cert)
                if mode=='external-signed-files':return
                require(fingerprint()!=fresh,'expected managed leaf')
                print('PASS lost files, automatic switch refused, explicit step-ca works with trusted root',flush=True)
                docker('compose','stop','step-ui')
                cert_file.write_bytes(new_cert)
                key_file.write_bytes(new_key)
                key_file.chmod(0o600)
                resume('files',0,new_cert)
                require(fingerprint()==fresh,'restored files')
            if mode=='external-http':
                unchanged=identity(),path.read_bytes(),(root/'.step-ui-inventory').read_bytes()
                switched=True
                for folder in ('fixture','install'):
                    mapping=kit/folder/'images.json'
                    entries={line[66:]:line[:64] for line in (kit.parent/'SHA256SUMS').read_text().splitlines()}
                    digest=entries['./'+arch+'/'+folder+'/images.json']
                    ui['image']=run('python3','-IB','scripts/switch-ui.py',str(mapping),digest).decode()
                    require(ui['image']==read(mapping)['images']['ui'][0],'unexpected external switch')
                    require(unchanged==(identity(),path.read_bytes(),(root/'.step-ui-inventory').read_bytes()),'external configuration changed')
                    probe()
                print('PASS external A B A, verified UI and persistent login without issuer restart',flush=True)
            if not bundled:
                ui['environment']['CA_ROOT_FINGERPRINT']='0'*64
                saved=state()
                setup('--no-build','up',reject='Inventory or CA changed')
                require(saved==state(),'changed after fingerprint rejection')
            print('PASS credentials absent in kit and captured output')
            print('PASS issuance/revocation, persistent login, unchanged issuer',flush=True)
        finally:
            resources.sweep(name)
            print('Cleaned',name,flush=True)


if __name__=='__main__':
    for mode in sys.argv[3:]:
        test(Path(sys.argv[1]),sys.argv[2],mode.startswith('bundled'),mode.endswith(('https','files','auto','ml')),
             'ml-dsa-65' if mode=='bundled-http' else 'ec-p384',mode.endswith('files'),mode)
