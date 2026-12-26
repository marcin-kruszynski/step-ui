"""Local only. Use both private, verified fixture builds from one assembly."""
import gzip
import json
import os
from pathlib import Path
import pty
import secrets
import select
import socket
import sqlite3
import subprocess as sp
import sys
import tarfile
import time
import urllib.request as http

import oci
from online_lab import loopback
from policy import require
from release import trial


def graph(reg, candidate, product, version):
    # Preserve the two different web builds and every rootfs diff ID.
    # Only the trial config supplies the local version to /api/version.
    def store(raw, kind):
        desc = oci.descriptor(raw, kind)
        ref = desc['digest']
        if reg.get(ref, kind, True) is None:
            reg.put(ref, kind, raw)
        require(reg.get(ref, kind)==raw, 'trial registry readback')
        return desc

    entries = {}
    for arch in oci.ARCHES:
        folder = candidate/arch
        record = json.loads((folder/(product+'.provenance.json')).read_bytes())
        with tarfile.open(folder/(product+'.tar')) as archive:
            row, = json.load(archive.extractfile('manifest.json'))
            raw = archive.extractfile(row['Config']).read()
            require(oci.sha(raw)==record['config'], 'changed trial input')
            config = json.loads(raw)
            require(config['architecture']==arch and config['os']=='linux', 'platform')
            fields = config['config']
            fields['Env'] = [v for v in fields['Env'] if not v.startswith('APP_VERSION=')]+['APP_VERSION='+version]
            fields['Labels']['org.opencontainers.image.version'] = version
            layers = []
            for name,diff in zip(row['Layers'],config['rootfs']['diff_ids'],strict=True):
                layer = archive.extractfile(name).read()
                if not layer.startswith(b'\x1f\x8b'):
                    layer = gzip.compress(layer,compresslevel=1,mtime=0)
                require(oci.sha(gzip.decompress(layer))==diff,'layer changed')
                layers.append(store(layer,oci.LAYER))
            manifest = oci.encode(dict(schemaVersion=2,mediaType=oci.MANIFEST,
                config=store(oci.encode(config),oci.CONFIG),layers=layers))
            entries[arch] = dict(store(manifest,oci.MANIFEST),platform=dict(os='linux',architecture=arch))
    index = oci.encode(dict(schemaVersion=2,mediaType=oci.INDEX,manifests=list(entries.values())))
    reg.put(version,oci.INDEX,index)
    return oci.sha(index),entries


def run(*args):
    return sp.check_output(['docker',*args],timeout=240,text=True).strip()


def compose(*args):
    return run('compose',*args)


def create_admin(password):
    master,slave = pty.openpty()
    proc = sp.Popen(['docker','compose','exec','step-ui','./main','admin','create'],
                    stdin=slave,stdout=slave,stderr=slave)
    os.close(slave)
    try:
        for prompt,word in [(b'username:', 'operator'),(b'New password:',password),(b'Confirm password:',password)]:
            buf = b''
            while prompt not in buf:
                require(select.select([master],[],[],45)[0],'admin terminal timeout')
                buf += os.read(master,4096)
            time.sleep(.25)
            os.write(master,word.encode()+b'\n')
        require(proc.wait(timeout=60)==0,'admin creation')
    finally:
        os.close(master)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def login(password, version, variant="fresh"):
    origin = 'http://localhost:'+os.environ['STEP_UI_PORT']
    data = json.dumps(dict(username='operator',password=password)).encode()
    client = http.build_opener(http.ProxyHandler({}))
    req = http.Request(origin+'/api/auth/login',data,{'Origin':origin,'Content-Type':'application/json'})
    with client.open(req,timeout=30) as reply:
        require(reply.status==200 and reply.headers['Set-Cookie'],'first login')
        cookie = reply.headers['Set-Cookie'].split(';')[0]
    def get(path):
        req = http.Request(origin+'/api/'+path,headers={'Cookie':cookie})
        with client.open(req,timeout=30) as reply:
            return json.load(reply)
    require(get('version')['version']==version,'running trial version')
    user = get('auth/me')
    require(user['authenticated'] and user['username']=='operator' and
            user['role']=='admin' and user['auth_source']=='local','identity or role changed')
    if variant!='fresh':
        require(user['admin']['id']==45,'replaced account')
        cert = get('certs/fixture')['certificate']
        require(cert['id']=='fixture' and cert['serial']==SERIAL,'full serial changed')
        events = get('audit?q=fixture')['events']
        require(any((e['id'],e.get('cert_id'),e['action'],e['who'])==
                    (61,'fixture','issued','operator') for e in events),'audit entry changed')
        require(get('settings/ca')['default_dns_suffix']=='s45.invalid','preference changed')
    print('PASS active API',os.environ['DOCKER_DEFAULT_PLATFORM'],variant,version,
          'login, identity, role' + (', serial, audit, setting' if variant!='fresh' else ''),flush=True)


def identity():
    ca = compose('ps','-q','step-ca')
    started = run('inspect','--format','{{.State.StartedAt}}',ca)
    fp = run('exec',ca,'step','certificate','fingerprint','/home/step/pki/certs/root_ca.crt')
    key = compose('exec','-T','step-ui','sha256sum','/app/state/current/store/data/settings.key')
    run('exec',ca,'test','!','-e','/home/step/pki/secrets/root_ca_key')
    print('CA StartedAt',started,'root',fp,flush=True)
    return ca,started,fp,key


def ready():
    for _ in range(120):
        cid = compose('ps','-q','step-ui')
        if cid and run('inspect','--format','{{.State.Health.Status}}',cid)=='healthy':
            return cid
        time.sleep(1)
    raise RuntimeError('trial readiness')


ROOT = Path(__file__).resolve().parents[2]
SERIAL = '340282366920938463463374607431768211455'


def check_fixture(source):
    require(source.is_dir() and all((source/p).is_file() and not (source/p).is_symlink()
            for p in ('init.sh','seed','checks')), 'missing s45-fixture, run tests/ci/s45-prepare')
    expected = ''.join(oci.sha((source/p).read_bytes())[7:]+'  '+p+'\n' for p in ('seed','init.sh'))
    require((source/'checks').read_text()==expected,'changed fixture helper')


def seed(source, dest, fp, password, variant):
    dest.mkdir(mode=0o700)
    sp.run([source/'seed',fp,variant],input=password.encode(),cwd=dest,check=True,timeout=45,
           stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    conn = sqlite3.connect((dest/'certs.db').resolve().as_uri()+'?mode=ro',uri=True)
    try:
        require(conn.execute('PRAGMA user_version').fetchone()==(0,), 'old fixture')
        require(conn.execute('SELECT id,username,role,auth_source FROM admin_users').fetchall()==
                [(45,'operator','admin','local')],'old account')
        expected = fp if variant=='bundled' else ''
        require(conn.execute('SELECT root_fingerprint,default_dns_suffix FROM ca_settings').fetchall()==
                [(expected,'s45.invalid')],'old settings')
        authorities = conn.execute('SELECT id,fingerprint FROM operation_authorities').fetchall()
        require(authorities==([] if variant=='bundled' else [(1,fp)]),'wrong issuer evidence')
        if variant=='external':
            require(conn.execute('SELECT o.state FROM operations o JOIN operation_keys k '
                    'ON k.operation_id=o.id AND k.scope=o.scope AND k.key=o.original_key').fetchall()==
                    [('rejected',)],'old journal')
        require(conn.execute('SELECT serial FROM certificates WHERE id=?',('fixture',)).fetchone()==
                (SERIAL,),'old serial')
        require(conn.execute('SELECT cert_id,action,who FROM audit_events WHERE id=61').fetchone()==
                ('fixture','issued','operator'),'old event')
    finally:
        conn.close()
    print('PASS source 3.3.0',os.environ['DOCKER_DEFAULT_PLATFORM'],variant,
          'ca_settings' if variant=='bundled' else 'operation_authorities',
          'account, role, serial, audit, setting',flush=True)


def old_pair(source, project, password):
    script = source/'init.sh'
    require(oci.sha(script.read_bytes())=='sha256:d8c80c40a89c87173d75e1bad4914a31596636c0c425afde15eae4bfe9f9f14a','old initializer')
    pin = json.loads((ROOT/'scripts/issuer.json').read_text())['index']
    ca = 'smallstep/step-ca:0.31.0@'+pin
    # Reserve the original volume names through Compose without fetching UI.
    mounts = {'ca-state':'/state','ca-client':'/client','ca-ui-data':'/inventory'}
    model = dict(services=dict(seed=dict(image=ca,network_mode='none',
        volumes=[name+':'+path for name,path in mounts.items()])),volumes={name:{} for name in mounts})
    Path('seed.json').write_text(json.dumps(model))
    compose('-f','seed.json','create','--pull','never')
    compose('-f','seed.json','rm','-f')
    args = ['run','--rm','--network','none','--pull','never','--log-driver','none','--user','0','--entrypoint','bash']
    for name,path in mounts.items():
        args.extend(['-v',project+'_'+name+':'+path])
    fp = run(*args,'--tmpfs','/home/step','-v',str(script)+':/old.sh:ro',ca,'-ec',r"""
export BUNDLED_CA_HOST=localhost STEP_UI_UID=12345 STEP_UI_GID=12346
bash /old.sh >/tmp/output 2>&1
cp -a /state/pki /home/step/
export STEPPATH=/home/step/pki
step-ca /home/step/pki/config/ca.json --password-file /home/step/pki/secrets/ca-password >/tmp/server 2>&1 &
pid=$!
for i in {1..20};do
 if step ca health --ca-url https://localhost:9000 --root /state/pki/certs/root_ca.crt >/dev/null 2>&1;then break;fi
 sleep 1
done
step ca health --ca-url https://localhost:9000 --root /state/pki/certs/root_ca.crt >/dev/null
if flock -xn /home/step/pki/db true; then exit 1;fi
kill -TERM "$pid";wait "$pid" || true
rm -rf /state/pki/db
cp -a /home/step/pki/db /state/pki/
chown -R 1000:1000 /state/pki/db
step certificate fingerprint /state/pki/certs/root_ca.crt
""")
    seed(source,Path('synthetic'),fp,password,'bundled')
    run(*args,'-v',str(Path('synthetic').resolve())+':/fixture:ro',ca,'-ec',
        'cp -a /fixture/. /inventory/; chown -R 12345:12346 /inventory')
    os.environ.update(STEP_UI_UID='12345',STEP_UI_GID='12346')
    return fp


def verify_import(cid):
    run('exec',cid,'sh','-ec',
        'test "$(id -u):$(id -g)" = 12345:12346 && '
        'test "$(stat -c %u:%g:%a /client/connection.json)" = 12345:12346:400 && '
        'test "$(stat -c %u:%g:%a /app/state)" = 12345:12346:700 && '
        'cmp /app/data/certs.db /app/state/current/store/backup/certs.db && '
        'cmp /app/data/settings.key /app/state/current/store/data/settings.key')
    print('PASS 3.3.0 source, backup, client mode and custom inventory owner',flush=True)


def external(project, source, ref, fp, password, version, first):
    # Join only the synthetic CA network. This second project has no CA image.
    root = Path('external')
    if first:
        root.mkdir()
        seed(source,root/'data',fp,password,'external')
        secret = json.loads(compose('exec','-T','step-ui','cat','/client/connection.json'))['password']
        (root/'pw').write_text(secret)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            (root/'port').write_text(str(sock.getsockname()[1]))
    text = (ROOT/'compose.existing.yml').read_text().replace('localhost/step-ui:0.0.0-trial.1',ref)
    (root/'compose.yml').write_text(text)
    override = dict(networks=dict(default=dict(external=True,name=project+'_default')),
                    services={'step-ui':dict(volumes=['./pw:/secret:ro'])})
    (root/'lab.json').write_text(json.dumps(override))
    saved = dict(os.environ)
    os.chdir(root)
    try:
        os.environ.update(COMPOSE_PROJECT_NAME=project+'ext',COMPOSE_FILE='compose.yml:lab.json',
                          STEP_UI_UID=str(os.getuid()),STEP_UI_GID=str(os.getgid()),
                          STEP_UI_PORT=Path('port').read_text(),CA_URL='https://step-ca:9000',
                          CA_ROOT_FINGERPRINT=fp,PROVISIONER_NAME='step-ui',PROVISIONER_PASSWORD_FILE='/secret')
        require(set(compose('config','--images').splitlines())=={ref},'unexpected issuer image')
        try:
            compose('up','-d')
            cid = ready()
            login(password,version,'external')
            run('exec',cid,'cmp','/app/data/certs.db','/app/state/current/store/backup/certs.db')
            print('PASS external 3.3.0 bind, file credential, UI only',version,flush=True)
        finally:
            if not first or sys.exc_info()[0]:
                compose('down','-v')
    finally:
        os.chdir('..')
        os.environ.clear()
        os.environ.update(saved)


def exercise(candidate, arch, source=None):
    project = 's45'+secrets.token_hex(12)
    work = Path.home()/project
    work.mkdir(mode=0o700)
    os.chdir(work)
    with socket.socket() as ui, socket.socket() as ca:
        for sock in (ui,ca):
            sock.bind(('127.0.0.1',0))
        os.environ.update(COMPOSE_PROJECT_NAME=project,STEP_UI_PORT=str(ui.getsockname()[1]),
                          BUNDLED_CA_PORT=str(ca.getsockname()[1]),DOCKER_DEFAULT_PLATFORM='linux/'+arch)
    print('Compose trial',arch,'engine',run('version','--format','{{.Server.Arch}}'),flush=True)
    password = secrets.token_urlsafe(34)
    with loopback(project) as (reg,base,log):
        refs = {}
        try:
            if source:
                old_fp = old_pair(source,project,password)
            for number,product in [('1','previous'),('2','ui')]:
                release = trial(number)
                require(release['assets']==[],'attachments')
                version = release['image'].split(':')[-1]
                ref = base+':'+version
                index,entries = graph(reg,candidate,product,version)
                require(not run('image','ls','-q',ref),'occupied image')
                refs[ref] = index
                text = release['body'].split('```yaml\n')[1].split('```')[0].replace('localhost/step-ui',base)
                if source:
                    text = (ROOT/'compose.bundled-existing.yml').read_text().replace(
                        'localhost/step-ui:0.0.0-trial.1',ref)
                if number=='2':
                    require(text==previous.replace('0.0.0-trial.1','0.0.0-trial.2'),'more than version changed')
                previous = text
                Path('compose.yml').write_text(text)
                start = log.stat().st_size
                compose('up','-d')
                cid = ready()
                traffic = log.read_text()[start:]
                endpoint = '/v2/'+project+'/manifests/'+version
                require(any(method+endpoint in traffic for method in ('GET ','HEAD ')),'no registry request')
                image = json.loads(run('inspect','--format','{{json .ImageManifestDescriptor}}',cid))
                require(image['digest']==entries[arch]['digest'] and
                        run('inspect','--format','{{.Config.Image}}',cid)==ref,'wrong trial image')
                if source:
                    verify_import(cid)
                    require(identity()[2]==old_fp,'replaced old root')
                if number=='1':
                    if not source:
                        create_admin(password)
                    login(password,version,'bundled' if source else 'fresh')
                    original = identity()
                    compose('restart','--no-deps','step-ui')
                    ready()
                login(password,version,'bundled' if source else 'fresh')
                if source:
                    external(project,source,ref,old_fp,password,version,number=='1')
                require(original==identity(),'issuer, key or process changed')
                print('PASS Compose pull',endpoint,index,arch,image['digest'],'login, same CA and key, zero attachments',flush=True)
        finally:
            if Path('external/lab.json').exists():
                # Clean a first-version external stack if the second pull failed.
                compose('-p',project+'ext','-f','external/compose.yml','-f','external/lab.json','down','-v')
            if Path('compose.yml').exists():
                compose('down','-v')
            elif Path('seed.json').exists():
                compose('-f','seed.json','down','-v')
            for ref,index in refs.items():
                if run('image','ls','-q',ref):
                    digests = json.loads(run('image','inspect','--format','{{json .RepoDigests}}',ref))
                    require(base+'@'+index in digests,'changed trial tag')
                    run('image','rm',ref)


if __name__=='__main__':
    candidate = Path(sys.argv[1]).resolve()
    source = candidate.parent/'s45-fixture'
    check_fixture(source)
    exercise(candidate,sys.argv[2])
    exercise(candidate,sys.argv[2],source)
