"""Local only. Use both private, verified fixture builds from one assembly."""
import gzip
import json
import os
from pathlib import Path
import pty
import secrets
import select
import socket
import ssl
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


def login(password, version, variant="fresh", write=False, plain=False):
    migrated = variant in ('bundled','external','restored400')
    scheme = 'https' if migrated and not plain else 'http'
    origin = scheme+'://localhost:'+os.environ['STEP_UI_PORT']
    data = json.dumps(dict(username='operator',password=password)).encode()
    handlers = [http.ProxyHandler({})]
    if scheme=='https':
        handlers.append(http.HTTPSHandler(context=ssl.create_default_context(cafile='anchor.pem')))
    client = http.build_opener(*handlers)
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
    if migrated:
        require(user['admin']['id']==45,'replaced account')
        cert = get('certs/fixture')['certificate']
        require(cert['id']=='fixture' and cert['serial']==SERIAL,'full serial changed')
        events = get('audit?q=fixture')['events']
        require(any((e['id'],e.get('cert_id'),e['action'],e['who'])==
                    (61,'fixture','issued','operator') for e in events),'audit entry changed')
        sso = get('settings/sso')
        require(sso['enabled'] and sso['active'] and sso['admin_group']=='fixture-admin' and sso['client_secret']=='set' and
                sso['redirect_url']==origin+'/api/auth/oidc/callback','OIDC callback or secret')
        pref = get('settings/ca')
        require(pref['default_dns_suffix']=='s45.invalid','preference changed')
        if write:
            require(not pref['append_dns_suffix'],'not the original preference')
            data = json.dumps(dict(default_dns_suffix='s45.invalid',append_dns_suffix=True)).encode()
            req = http.Request(origin+'/api/settings/ca',data,{'Origin':origin,'Cookie':cookie,
                               'Content-Type':'application/json'},method='PUT')
            with client.open(req,timeout=30) as reply:
                require(reply.status==200,'update preference')
        require(get('settings/ca')['append_dns_suffix'] is True,'post-import write lost')
    print('PASS active API',os.environ['DOCKER_DEFAULT_PLATFORM'],variant,scheme,version,
          'login, identity, role' + (', serial, audit, original + new setting, OIDC' if migrated else ''),flush=True)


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


def seed(source, dest, fp, password, variant, plain=False):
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
    print('PASS source 3.3.0',os.environ['DOCKER_DEFAULT_PLATFORM'],variant,'http' if plain else 'https',
          'ca_settings' if variant=='bundled' else 'operation_authorities',
          'account, role, serial, audit, setting',flush=True)


def legacy_transport(mode):
    port = os.environ['STEP_UI_PORT']
    if mode=='http':
        # The two unmodified HTTP defaults from cde75363:example.env.
        Path('.env').write_text('STEP_UI_HTTPS_PORT=443\nSTEP_UI_TLS_MODE=auto\n')
        os.environ.pop('STEP_UI_TLS_MODE',None)
        os.environ.pop('STEP_UI_HTTPS_PORT',None)
    else:
        os.environ.update(STEP_UI_HTTPS_PORT=port,STEP_UI_TLS_MODE=mode)
    scheme = 'http' if mode=='http' else 'https'
    os.environ.update(OIDC_ISSUER_URL='https://127.0.0.1:1',OIDC_CLIENT_ID='fixture',OIDC_ADMIN_GROUP='fixture-admin',
                      OIDC_CLIENT_SECRET=secrets.token_urlsafe(24),
                      OIDC_REDIRECT_URL=scheme+'://localhost:'+port+'/api/auth/oidc/callback')


def manifest(cid, ref, expected):
    image = json.loads(run('inspect','--format','{{json .ImageManifestDescriptor}}',cid))
    require(image['digest']==expected and
            run('inspect','--format','{{.Config.Image}}',cid)==ref,'wrong trial image')


def old_pair(source, project, password, plain=False):
    script = source/'init.sh'
    require(oci.sha(script.read_bytes())=='sha256:d8c80c40a89c87173d75e1bad4914a31596636c0c425afde15eae4bfe9f9f14a','old initializer')
    ca = official()
    # Reserve the original volume names through Compose without fetching UI.
    mounts = {'ca-state':'/state','ca-client':'/client','ca-ui-data':'/inventory'}
    if not plain:
        mounts['proxy-certs']='/managed'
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
if [ -d /managed ]; then
umask 077
mkdir /managed/leaf
cd /state/pki
step certificate create localhost /tmp/site.crt /tmp/site.key --profile leaf --ca certs/intermediate_ca.crt --ca-key secrets/intermediate_ca_key --ca-password-file secrets/ca-password --no-password --insecure --curve P-384 --kty EC --not-after 8760h >/tmp/log 2>&1 || { cat /tmp/log; exit 1; }
cat /tmp/site.crt certs/intermediate_ca.crt /tmp/site.key >/managed/leaf/site.pem
cp certs/root_ca.crt /managed/leaf/root.crt
echo step-ca >/managed/mode
chmod 0444 /managed/mode
chown -R 12345:12346 /managed/leaf
fi
step certificate fingerprint /state/pki/certs/root_ca.crt
""")
    if not plain:
        Path('anchor.pem').write_text(run(*args,ca,'-ec','cat /managed/leaf/root.crt')+'\n')
        Path('tls').mkdir()
    legacy_transport('http' if plain else 'auto')
    seed(source,Path('synthetic'),fp,password,'bundled',plain)
    run(*args,'-v',str(Path('synthetic').resolve())+':/fixture:ro',ca,'-ec',
        'cp -a /fixture/. /inventory/; chown -R 12345:12346 /inventory')
    os.environ.update(STEP_UI_UID='12345',STEP_UI_GID='12346')
    return fp


def verify_import(cid, plain=False):
    run('exec',cid,'sh','-ec',
        'test "$(id -u):$(id -g)" = 12345:12346 && '
        'test "$(stat -c %u:%g:%a /client/connection.json)" = 12345:12346:400 && '
        'test "$(stat -c %u:%g:%a /app/state)" = 12345:12346:700 && '
        'cmp /app/data/certs.db /app/state/current/store/backup/certs.db && '
        'cmp /app/data/settings.key /app/state/current/store/data/settings.key')
    if not plain:
        run('exec',cid,'sh','-ec',
            'cmp /managed/leaf/site.pem /app/state/current/store/tls/leaf/site.pem && '
            'test ! -e /managed/leaf/site.pem.pending')
    print('PASS 3.3.0 source, backup, client mode and custom inventory owner',flush=True)


def remove_trials(refs):
    for ref,index in refs.items():
        if run('image','ls','-q',ref):
            digests = json.loads(run('image','inspect','--format','{{json .RepoDigests}}',ref))
            require(ref.rsplit(':',1)[0]+'@'+index in digests,'changed trial tag')
            run('image','rm',ref)


def rejected(*args, reason):
    proc = sp.run(['docker','compose',*args],capture_output=True,timeout=120)
    require(proc.returncode and reason in proc.stderr+proc.stdout,'unexpected refusal')


def lost_volumes(service):
    # Reuse a downloaded reference only after cold-pull checks. A different
    # project has empty volumes but an old installation witness on the host.
    project = 'lost'+secrets.token_hex(12)
    root = Path(project)
    root.mkdir()
    (root/'compose.yml').write_bytes(Path('compose.yml').read_bytes())
    args = ('-p',project,'-f',str(root/'compose.yml'))
    try:
        for name in ('.step-ui-inventory','.step-ui-inventory.pending'):
            witness = root/name
            if witness.is_dir():
                witness.rmdir()
            witness.write_text('old-project')
            rejected(*args,'run','--rm','--no-deps',service,reason=b'Previous installation detected')
            witness.unlink()
        print('PASS missing volumes and both legacy markers',service,os.environ['DOCKER_DEFAULT_PLATFORM'],flush=True)
    finally:
        compose(*args,'down','-v')


def check_http_model(service):
    services = json.loads(compose('config','--format','json'))['services']
    require(services[service]['environment']['HTTP_LEGACY_MODE']=='auto' and
            'STEP_UI_TLS_MODE' not in services['step-ui']['environment'] and
            [p['target'] for p in services['step-ui']['ports']]==[8080],
            'historical HTTP defaults changed')


def refuse_downgrade(ref, service, mode):
    # Simulate the legacy init-tls.sh result in this disposable project.
    volume = os.environ['COMPOSE_PROJECT_NAME']+'_proxy-certs'
    run('run','--rm','--network','none','--pull','never','--user','0',
        '-v',volume+':/managed','--entrypoint','sh',ref,'-ec',
        'test -z "$(ls -A /managed)"; set -C; echo "$1" >/managed/mode; chmod 0444 /managed/mode','sh',mode)
    rejected('run','--rm','--no-deps',service,reason=b'Possible previous HTTPS installation')
    print('PASS HTTP auto rejected HTTPS evidence',service,mode,os.environ['DOCKER_DEFAULT_PLATFORM'],flush=True)


def external(project, source, candidate, arch, fp, plain=False):
    # A separate registry name keeps both pulls cold even on a shared daemon.
    saved = dict(os.environ)
    name = project+'ext'
    password = secrets.token_urlsafe(34)
    helper = run('inspect','--format','{{.Config.Image}}',compose('ps','-q','step-ui'))
    secret = json.loads(compose('exec','-T','step-ui','cat','/client/connection.json'))['password']
    Path('external').mkdir()
    os.chdir('external')
    refs = {}
    try:
        Path('pw').write_text(secret)
        override = dict(networks=dict(default=dict(external=True,name=project+'_default')),
                        services={'step-ui':dict(volumes=['./pw:/secret:ro'])})
        Path('lab.json').write_text(json.dumps(override))
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            os.environ.update(COMPOSE_PROJECT_NAME=name,COMPOSE_FILE='compose.yml:lab.json',
                              STEP_UI_UID=str(os.getuid()),STEP_UI_GID=str(os.getgid()),
                              STEP_UI_PORT=str(sock.getsockname()[1]),CA_URL='https://step-ca:9000',
                              CA_ROOT_FINGERPRINT=fp,PROVISIONER_NAME='step-ui',PROVISIONER_PASSWORD_FILE='/secret')
        variant = 'external' if source else 'fresh-external'
        if source:
            seed(source,Path('data'),fp,password,'external',plain)
            legacy_transport('http' if plain else 'files')
        if source and not plain:
            Path('tls').mkdir()
            sp.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-384',
                    '-nodes','-days','30','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                    '-addext','basicConstraints=critical,CA:FALSE','-keyout','tls/privkey.pem',
                    '-out','tls/cert.pem'],check=True,stderr=sp.DEVNULL)
            Path('anchor.pem').write_bytes(Path('tls/cert.pem').read_bytes())
        existing = 'compose.existing.yml' if plain else 'compose.existing.https.yml'
        template = (ROOT/(existing if source else 'compose.external.yml')).read_text()
        with loopback(name) as (reg,base,log):
            for number,product in [('1','previous'),('2','ui')]:
                version = trial(number)['image'].split(':')[-1]
                ref = base+':'+version
                index,entries = graph(reg,candidate,product,version)
                require(not run('image','ls','-q',ref),'occupied external image')
                refs[ref] = index
                text = template.replace('localhost/step-ui:0.0.0-trial.1',ref)
                if number=='2':
                    require(text==previous.replace('0.0.0-trial.1','0.0.0-trial.2'),'external update drift')
                previous = text
                Path('compose.yml').write_text(text)
                require(set(compose('config','--images').splitlines())=={ref},'unexpected issuer image')
                if source and not plain and number=='1':
                    # Historical proxy-certs recorded files mode before Caddy started.
                    legacy = dict(services=dict(init=dict(image=helper,network_mode='none',
                        volumes=['proxy-certs:/managed'],user='0',entrypoint=['sh','-ec',
                        'echo files >/managed/mode; chmod 0444 /managed/mode'])),volumes={'proxy-certs':{}})
                    Path('legacy.json').write_text(json.dumps(legacy))
                    compose('-f','legacy.json','run','--rm','--pull','never','init')
                if plain:
                    check_http_model('init-state')
                start = log.stat().st_size
                compose('up','-d')
                cid = ready()
                endpoint = '/v2/'+name+'/manifests/'+version
                traffic = log.read_text()[start:]
                require(any(method+endpoint in traffic for method in ('GET ','HEAD ')),'external registry request')
                expected = entries[arch]['digest']
                manifest(cid,ref,expected)
                if number=='1':
                    if not source:
                        create_admin(password)
                    login(password,version,variant,write=bool(source),plain=plain)
                    compose('restart','--no-deps','step-ui')
                    cid = ready()
                    manifest(cid,ref,expected)
                login(password,version,variant,plain=plain)
                if source:
                    run('exec',cid,'sh','-ec',
                        'cd /app/state/current/store; cmp /app/data/certs.db backup/certs.db; '
                        'cmp /app/data/settings.key backup/settings.key; cmp /app/data/settings.key data/settings.key')
                    if not plain:
                        run('exec',cid,'sh','-ec',
                            'cd /app/state/current/store; cmp /supplied/privkey.pem supplied/privkey.pem; '
                            'cmp /supplied/cert.pem supplied/cert.pem')
                print('PASS Compose pull',variant,'https' if source and not plain else 'http',endpoint,index,arch,expected,'UI only',flush=True)
            if plain:
                refuse_downgrade(ref,'init-state','files')
                return
            if not source:
                lost_volumes('init-state')
            compose('stop','step-ui')
            rejected('run','--rm','--no-deps','-e','CA_URL=https://127.0.0.1:1','step-ui',
                     reason=b'cannot verify live CA root')
            print('PASS unavailable external CA',arch,variant,flush=True)
    finally:
        try:
            if Path('compose.yml').exists():
                compose('down','-v')
            remove_trials(refs)
        finally:
            os.chdir('..')
            os.environ.clear()
            os.environ.update(saved)


def official():
    return 'smallstep/step-ca:0.31.0@'+json.loads((ROOT/'scripts/issuer.json').read_text())['index']


def restore_four(project, ref, expected, original, password, version):
    # A stopped schema-400 inventory is bound to this exact project. Use
    # distinct volumes for every restored component, including root escrow.
    compose('down')
    model = json.loads(compose('config','--format','json'))
    names = {k:project+'_restore_'+k for k in model['volumes']}
    Path('restore').mkdir()
    Path('restore/compose.yml').write_text(Path('compose.yml').read_text())
    Path('restore/anchor.pem').write_bytes(Path('anchor.pem').read_bytes())
    Path('restore/volumes.json').write_text(json.dumps(dict(volumes={
        k:dict(name=v) for k,v in names.items()})))
    os.chdir('restore')
    os.environ['COMPOSE_FILE']='compose.yml:volumes.json'
    os.environ['STEP_UI_TLS_MODE']='step-ca'
    try:
        compose('create','--pull','never')
        args = ['run','--rm','--network','none','--pull','never','--log-driver','none','--user','0','--entrypoint','bash']
        for k in ('issuer','client','state','escrow','proxy-certs'):
            args.extend(['-v',project+'_'+k+':/saved/'+k+':ro'])
        for k in ('ca-state','ca-client','ca-ui-data','ca-root-key','proxy-certs'):
            args.extend(['-v',names[k]+':/'+k])
        restore = r"""
cp -a /saved/issuer/. /ca-state/
cp -a /saved/client/. /ca-client/
cp -a /saved/state/current/store/data/. /ca-ui-data/
cp -a /saved/proxy-certs/. /proxy-certs/
cp -a /saved/escrow/root_ca_key{,-password} /ca-root-key/
for pair in issuer:ca-state client:ca-client state/current/store/data:ca-ui-data proxy-certs:proxy-certs; do
    diff -r /saved/${pair%:*} /${pair#*:}
done
test ! -e /ca-state/pki/secrets/root_ca_key
test "$(stat -c '%u:%g' /ca-ui-data)" = 12345:12346
"""
        run(*args,official(),'-ec',restore+'cp /ca-state/pki/secrets/ca-password /ca-root-key/root_ca_key-password')
        # Reject the mixed key in disposable destinations, then retry with
        # empty destinations and the intact stopped originals.
        rejected('run','--rm','--no-deps','init-ca',reason=b'Incomplete or conflicting installation')
        compose('down','-v')
        compose('create','--pull','never')
        run(*args,official(),'-ec',restore)
        compose('up','-d','--wait','step-ca')
        pending = '/proxy-certs/leaf/site.pem.pending'
        run(*args,official(),'-ec','touch '+pending)
        rejected('run','--rm','--no-deps','step-ui',reason=b'reconcile pending issuance')
        run(*args,official(),'-ec','test -f '+pending+' && rm '+pending)
        rejected('run','--rm','--no-deps','-e','CA_URL=https://127.0.0.1:1','step-ui',
                 reason=b'cannot verify live CA root')
        compose('run','--rm','--no-deps','step-ui','sh','-ec','test ! -e /app/state/current')
        print('PASS pending preserved and offline first import refused',expected,flush=True)
        # Simulate divergence after a refused import, on the disposable
        # restored source only. The protected original stays read-only.
        compose('stop','step-ca')
        run(*args,official(),'-ec','set -C; echo changed >/ca-state/pki/db/extra')
        rejected('run','--rm','--no-deps','init-ca',reason=b'Incomplete or conflicting installation')
        run(*args,official(),'-ec','rm /ca-state/pki/db/extra; diff -r /saved/issuer /ca-state')
        print('PASS same-root Badger drift refused',expected,flush=True)
        compose('up','-d')
        cid = ready()
        manifest(cid,ref,expected)
        verify_import(cid)
        require(identity()[2:]==original[2:],'restore identity')
        login(password,version,'restored400')
        compose('stop','step-ui')
        offline = compose('run','--rm','-d','--no-deps','-e','CA_URL=https://127.0.0.1:1','step-ui')
        try:
            manifest(offline,ref,expected)
            for _ in range(60):
                if sp.run(['docker','exec',offline,'./main','healthcheck'],capture_output=True,timeout=10).returncode==0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError('cached restart failed')
            print('PASS verified offline restart',expected,flush=True)
        finally:
            run('stop',offline)
        print('PASS matching schema 400 volumes, separate escrow, mixed key refused',expected,flush=True)
    finally:
        try:
            compose('down','-v')
        finally:
            os.chdir('..')
            del os.environ['COMPOSE_FILE']
            os.environ['STEP_UI_TLS_MODE']='auto'


def exercise(candidate, arch, source=None, plain=False):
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
                old_fp = old_pair(source,project,password,plain)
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
                    template = 'compose.bundled-existing.yml' if plain else 'compose.bundled-existing.https.yml'
                    text = (ROOT/template).read_text().replace(
                        'localhost/step-ui:0.0.0-trial.1',ref)
                if number=='2':
                    require(text==previous.replace('0.0.0-trial.1','0.0.0-trial.2'),'more than version changed')
                previous = text
                Path('compose.yml').write_text(text)
                if plain:
                    check_http_model('init-ca')
                start = log.stat().st_size
                compose('up','-d')
                cid = ready()
                traffic = log.read_text()[start:]
                endpoint = '/v2/'+project+'/manifests/'+version
                require(any(method+endpoint in traffic for method in ('GET ','HEAD ')),'no registry request')
                expected = entries[arch]['digest']
                manifest(cid,ref,expected)
                if source:
                    verify_import(cid,plain)
                    require(identity()[2]==old_fp,'replaced old root')
                if number=='1':
                    if not source:
                        create_admin(password)
                    login(password,version,'bundled' if source else 'fresh',write=bool(source),plain=plain)
                    original = identity()
                    compose('restart','--no-deps','step-ui')
                    cid = ready()
                    manifest(cid,ref,expected)
                    if source:
                        verify_import(cid,plain)
                login(password,version,'bundled' if source else 'fresh',plain=plain)
                require(original==identity(),'issuer, key or process changed')
                print('PASS Compose pull','bundled' if source else 'fresh','https' if source and not plain else 'http',endpoint,index,arch,expected,'login, same CA and key, zero attachments',flush=True)
            if not source:
                lost_volumes('init-ca')
            external(project,source,candidate,arch,original[2],plain)
            require(original==identity(),'external checks disrupted CA')
            if plain:
                refuse_downgrade(ref,'init-ca','step-ca')
            elif source:
                restore_four(project,ref,expected,original,password,version)
        finally:
            if Path('compose.yml').exists():
                compose('down','-v')
            elif Path('seed.json').exists():
                compose('-f','seed.json','down','-v')
            remove_trials(refs)


if __name__=='__main__':
    candidate = Path(sys.argv[1]).resolve()
    source = candidate.parent/'s45-fixture'
    check_fixture(source)
    exercise(candidate,sys.argv[2])
    exercise(candidate,sys.argv[2],source,plain=True)
    exercise(candidate,sys.argv[2],source)
