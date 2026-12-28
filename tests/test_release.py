"""Offline service doubles over anonymous pipes. The CLI runs in a new interpreter with a PTY and a credential pipe."""
import base64
from datetime import datetime, timezone
from email.utils import formatdate
import io
import json
import os
from pathlib import Path
import pty
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from contextlib import ExitStack
from urllib.parse import urlsplit, parse_qs
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts/distribution'))
import material
import oci
import release
import service
import policy
from policy import SOURCE, tags
VERSION = "4.0.0"  # archived operator fixture only
from oci import encode,sha,descriptor,blob
from service import PROJECT,REPO,USER,UID

# Independent fixture for the manual workflow, plus a service-generated Receipt job.
JOBS = set('server panel config installers lint bootstrap controls installation browser stage material'.split()) | {
    'Release rehearsal / baseline','Release rehearsal / transition','Release rehearsal / migration',
    'UI archive and isolated issuer trial (amd64)','UI archive and isolated issuer trial (arm64)',
    'Installation / amd64','Installation / arm64',
}

REV,TREE,RUN = 'a'*40,'b'*40,'12345678-1'
WHO = dict(login=USER,id=UID,type='User')
REPOSITORY = dict(id=45,owner=WHO,full_name=REPO,default_branch='master',permissions={'push':True},
                  archived=False,private=False)


def fixture(root, version=VERSION):
    for arch in oci.ARCHES:
        folder = root/arch
        folder.mkdir()
        labels = {'org.opencontainers.image.source':SOURCE,'org.opencontainers.image.version':version,
                  'org.opencontainers.image.revision':REV,'io.step-ui.tree':TREE,'io.step-ui.run':RUN}
        layer = b'lab-layer'
        config = encode(dict(os='linux',architecture=arch,config=dict(Labels=labels),rootfs=dict(diff_ids=[sha(layer)])))
        manifest = encode(dict(schemaVersion=2,mediaType=oci.MANIFEST,config=descriptor(config,oci.CONFIG),
                               layers=[descriptor(layer,oci.LAYER)]))
        with tarfile.open(folder/'ui.tar','w') as archive:
            for data in (config,layer,manifest):
                entry = tarfile.TarInfo(blob(sha(data)))
                entry.size = len(data)
                archive.addfile(entry,io.BytesIO(data))
            data = encode(dict(manifests=[descriptor(manifest,oci.MANIFEST)]))
            entry = tarfile.TarInfo('index.json')
            entry.size = len(data)
            archive.addfile(entry,io.BytesIO(data))
        def save(name, value):
            (folder/name).write_bytes(encode(value))
        save('ui.build.json',{'containerimage.digest':sha(manifest)})
        ident = dict(revision=REV,tree=TREE,run=RUN,arch=arch)
        save('ui.provenance.json',dict(ident,product='ui',config=sha(config),footer=version,
             manifest=sha(manifest),build=material.digest(folder/'ui.build.json')))
        save('ui.cdx.json',dict(metadata=dict(component=dict(properties=[
             dict(name='aquasecurity:trivy:ImageID',value=sha(config))]))))
        save('ui.scan.json',dict(Metadata=dict(ImageID=sha(config))))
        save('issuer-proof.json',dict(tree=TREE,revision=REV,platform=arch,status='pass'))
        save('db.json',{})
        save('dependencies.json',{})
        save('scan-proof.json',dict(ident,reports={p.name:material.digest(p) for p in folder.glob('*.json')}))
    material.build(root,REV,TREE,RUN)
    data = (root/'release.tar').read_bytes()
    out = io.BytesIO()
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('release.tar',data)
    return data,out.getvalue()


class Fake:
    def __init__(self, path):
        data,self.zip = fixture(path)
        self.token = 'ghp_'+secrets.token_hex(24)
        self.tag = self.item = None
        self.registry,self.assets,self.grants = {},{},{}
        self.events,self.writes = [],[]
        self.hidden = self.lost = self.wrong = False
        self.lose_manifest = False
        self.created = False
        self.user = WHO
        self.change_actor = False
        self.master = REV
        self.run = dict(id=12345678,run_attempt=1,event='workflow_dispatch',head_branch='master',head_sha=REV,
                        status='completed',conclusion='success',path=service.WORKFLOW,repository=REPOSITORY,
                        head_repository=REPOSITORY)
        receipt = f'Receipt 77 {sha(self.zip)[7:]} {sha(data)[7:]}'
        self.jobs = [dict(name=j,run_id=12345678,run_attempt=1,head_sha=REV,status='completed',conclusion='success')
                     for j in sorted(JOBS|{receipt})]
        self.artifact = dict(id=77,name='release-'+RUN,expired=False,digest=sha(self.zip),
                             workflow_run=dict(id=12345678,head_sha=REV,head_branch='master',
                                               repository_id=45,head_repository_id=45))
        self.package_id = 99
        self.package_owner = WHO
        self.delay = False
        self.visibility = 'public'
        self.linked = True
        self.anonymous = True
        self.unavailable = None
        self.public_reads = []
        self.scopes = 'public_repo, write:packages'
        self.failure = None
        self.access = []
        self.session = secrets.token_hex(18)
        self.downloads = self.asset_offset = 0
        self.bad_bytes = False
        self.grant_markers = []

    def event(self,kind,payload):
        self.events.append(dict(type=kind,id=str(100+len(self.events)),repo=dict(id=45,name=REPO),
                          created_at=datetime.now(timezone.utc).isoformat(timespec='seconds'),actor=WHO,payload=payload))

    def route(self, method, url, headers, data):
        auth = headers.get("Authorization","")
        loc = urlsplit(url)
        path = loc.path
        args = parse_qs(loc.query)
        writing = method!='GET'
        if writing:
            self.writes.append((method,path,args.get('digest'),args.get('name')))
            if self.change_actor:
                self.user = dict(WHO,id=42)
        if loc.netloc=='ghcr.io':
            if path=='/token':
                assert not writing and args['service']==['ghcr.io']
                push = args['scope']==['repository:'+REPO+':pull,push']
                assert push or args['scope']==['repository:'+REPO+':pull']
                if auth:
                    assert auth=='Basic '+base64.b64encode((USER+':'+self.token).encode()).decode()
                    assert args['account']==[USER]
                else:
                    assert not push and 'account' not in args
                    if not self.anonymous:
                        return 403,{},{}
                if push:
                    self.access.append('grant')
                    if self.failure=='grant':
                        return 403,{},{}
                    if self.failure=='switch' and self.tag:
                        self.user = dict(WHO,id=42)
                grant = secrets.token_hex(18)
                self.grant_markers.append(grant.encode())
                self.grants[grant] = (bool(auth),push)
                return 200,{},dict(token=grant)
            assert path.startswith('/v2/'+REPO+'/')
            personal,push = self.grants.pop(auth.removeprefix('Bearer '))
            assert push==(writing or '/uploads/' in path)
            if writing:
                self.access.append('write')
                if self.failure=='scope':
                    self.scopes = 'public_repo, read:packages'
                if self.failure=='account' and '/manifests/' in path:
                    self.user = dict(WHO,id=42)
            if method=='POST':
                location = path+'123?_state='+self.session
                if self.failure=='location':
                    location = 'https://other.invalid'+location
                if self.failure=='query':
                    location += '&digest='+sha(b'other')
                return (403 if self.failure=='status' else 202),{'Location':location},b''
            if '/uploads/' in path:
                assert args['_state']==[self.session]
                if not writing:
                    return (404 if self.failure=='session' else 204),{},b''
                assert args['digest']==[sha(data)]
            ref = args.get('digest',[path.split('/')[-1]])[0]
            if writing:
                self.registry[ref] = data
                self.created |= '/manifests/' in path
                digest = sha(data) if self.failure!='digest' else sha(b'wrong')
                return 201,{'Docker-Content-Digest':digest},b''
            if not personal:
                self.public_reads.append(ref)
                if self.unavailable==ref:
                    return 403,{},b''
            if ref not in self.registry:
                return 404,{},b''
            raw = self.registry[ref] if self.failure!='content' else b'changed'
            return 200,{'Docker-Content-Digest':sha(raw)},raw
        if loc.netloc=='github.com':
            assert not auth
            return 200,{},self.assets.get(path.split('/')[-1],b'public')
        if writing or auth:
            assert auth=='Bearer '+self.token
        if path=='/user':
            self.access.append('user')
            return 200,{'X-OAuth-Scopes':self.scopes},self.user
        if path==release.PACKAGE:
            if self.delay or not self.created:
                return 404,{},{}
            return 200,{},dict(id=self.package_id,owner=self.package_owner,name='step-ui',package_type='container',visibility=self.visibility,
                               repository=REPOSITORY if self.linked else None)
        assert path.startswith(PROJECT)
        key = path[len(PROJECT):]
        if key=='/git/refs' and writing:
            value = json.loads(data)
            self.tag = dict(ref=value['ref'],object=dict(type='commit',sha=value['sha']))
            self.event('CreateEvent',dict(ref_type='tag',ref=release.TAG))
            return 201,{},self.tag
        if path==release.REF:
            return (200,{},self.tag) if self.tag else (404,{},{})
        if key=='/releases' and writing:
            self.item = dict(json.loads(data),author=WHO,id=22)
            return 201,{},self.item
        if key=='/releases/22/assets' and writing:
            name = args['name'][0]
            self.assets[name] = data
            return 201,{},self.uploads()[-1]
        if key.startswith('/releases/assets/'):
            self.downloads += 1
            if self.bad_bytes:
                return 200,{},b'changed'
            return 200,{},list(self.assets.values())[int(key.split('/')[-1])-1-self.asset_offset]
        if method=='PATCH':
            self.item.update(json.loads(data))
            self.event('ReleaseEvent',dict(action='published',release=self.item))
            return 200,{},self.item
        if key=='/releases' and self.item:
            self.item['assets'] = self.uploads()
        routes = {'':REPOSITORY,'/commits/master':dict(sha=self.master,commit=dict(tree=dict(sha=TREE))),
                  '/actions/runs/12345678':self.run,
                  '/actions/runs/12345678/attempts/1/jobs':dict(total_count=len(self.jobs),jobs=self.jobs),
                  '/actions/artifacts/77':self.artifact,'/actions/artifacts/77/zip':self.zip,
                  '/events':[] if self.hidden else self.events,'/releases':[self.item] if self.item else [],
                  '/releases/22':self.item,'/releases/22/assets':self.uploads(),
                  '/releases/tags/'+release.TAG:self.item}
        return 200,{},routes[key]

    def uploads(self):
        return [dict(id=i+self.asset_offset,name=k,download_count=self.downloads,uploader=WHO if not self.wrong else dict(WHO,id=1),state='uploaded',digest=sha(v),
                     browser_download_url=SOURCE+'/releases/download/'+release.TAG+'/'+k)
                for i,(k,v) in enumerate(self.assets.items(),1)]


def archived_operator():
    # Keep historical operator coverage behind test-only pipe doubles.
    stack = ExitStack()
    for module in (release, service, material, oci):
        stack.enter_context(patch.object(module, 'VERSION', VERSION))
    for module in (service,release):
        stack.enter_context(patch.object(module, 'publication', policy.stable))
    stack.enter_context(patch.object(release,'TAG','v'+VERSION))
    stack.enter_context(patch.object(release,'REF',PROJECT+'/git/ref/tags/v'+VERSION))
    return stack


class LocalPolicy(unittest.TestCase):
    def test_refusal_before_operator_inputs(self):
        for version in ('4.0.1-dev','4.0.0'):
            with patch.object(release,'VERSION',version), patch.object(service,'VERSION',version):
                with self.assertRaises(ValueError):
                    release.main()
                with self.assertRaises(ValueError):
                    service.Service(None,REV,TREE,1,1)
                with self.assertRaises(ValueError):
                    service.Service.__new__(service.Service).bind_release(None,None,'images',release.IMAGE,version)

    def test_local_index(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            fixture(root,policy.VERSION)
            layout = root/'material/oci'
            index = material.verify(root/'material',REV,TREE,RUN)
            def fetch(digest,kind):
                return (layout/blob(digest)).read_bytes()
            for wrong in (policy.PREVIOUS,'4.0.1-dev.0','4.0.0'):
                with self.assertRaises(ValueError):
                    oci.validate(index,fetch,wrong,REV,TREE,RUN)
            with self.assertRaises(ValueError):
                oci.validate(index,fetch,policy.VERSION,REV,TREE,'other')
            with self.assertRaises(ValueError):
                oci.validate(index,fetch,policy.PREVIOUS,REV,TREE,RUN,fixture=True)

    def test_upgrade_direction(self):
        self.assertEqual(policy.upgrade(policy.PREVIOUS,policy.VERSION),'4.0.1-0')
        for wrong in ('4.0.1-dev.0',policy.VERSION,'4.0.0','4.0.2-0'):
            with self.assertRaises(ValueError):
                policy.upgrade(wrong,policy.VERSION)
            with self.assertRaises(ValueError):
                oci.validate(b'',None,wrong,fixture=True)
        with self.assertRaises(ValueError):
            policy.upgrade(policy.VERSION,policy.PREVIOUS)

    def test_local_examples(self):
        self.assertEqual(policy.VERSION,'4.0.1-dev')
        self.assertEqual(release.trial('2')['image'],'localhost/step-ui:'+policy.VERSION)
        examples = [ROOT/'compose.yml', *ROOT.glob('samples/compose*.yml'),
                    *ROOT.glob('migration/3.3.0/compose*.yml')]
        self.assertEqual(len(examples), 6)
        for file in examples:
            self.assertEqual(file.read_text().splitlines()[0],'x-ui: &ui '+release.trial('2')['image'])


def local_cli():
    """Only replace the wire and the checkout. The real operator runs without sockets."""
    requests = os.fdopen(int(sys.argv.pop(1)),'wb')
    replies = os.fdopen(int(sys.argv.pop(1)),'rb')
    def local(method,url,data=None,headers=None):
        data = data or b''
        requests.write(encode([method,url,headers,len(data)])+b'\n'+data)
        requests.flush()
        line = replies.readline()
        if not line:
            raise ConnectionError('lost response')
        code,h,size = json.loads(line)
        return code,h,replies.read(size)
    service.request = local
    release.checkout = lambda:(REV,TREE)
    def audit(event,args):
        if event.startswith('socket.') or event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn'):
            raise RuntimeError('network or child process')
    sys.addaudithook(audit)
    with archived_operator():
        release.main()


class Operator(unittest.TestCase):
    def setUp(self):
        self.addCleanup(archived_operator().close)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.fake = Fake(self.home)
        (self.home/'notes').write_text('Synthetic notes')
        self.errors = []

    def serve(self,request_fd,reply_fd):
        f = self.fake
        with os.fdopen(request_fd,'rb') as requests, os.fdopen(reply_fd,'wb') as replies:
            for line in requests:
                try:
                    method,url,headers,size = json.loads(line)
                    assert url.startswith('https://')
                    code,h,b = f.route(method,url,headers,requests.read(size))
                    if (f.lost and method!='GET') or (
                            f.lose_manifest and method=='PUT' and '/manifests/' in url):
                        f.lost = f.lose_manifest = False
                        return
                    h['Date'] = formatdate(usegmt=True)
                    raw = b if isinstance(b,bytes) else encode(b)
                    replies.write(encode([code,h,len(raw)])+b'\n'+raw)
                    replies.flush()
                except Exception as exc:
                    self.errors.append(type(exc).__name__)
                    return

    def cli(self,mode='plan',phase='images',approval=None,fail=False):
        master,slave = pty.openpty()
        read,write = os.pipe()
        marker = self.fake.token.encode()
        request_fd,send = os.pipe()
        receive,reply_fd = os.pipe()
        server = Thread(target=self.serve,args=(request_fd,reply_fd),daemon=True)
        server.start()
        args = [sys.executable,'-IB',__file__,str(send),str(receive),mode,phase,
                '--credential-fd',str(read),'--state',str(self.home),'--run','12345678','--attempt','1',
                '--notes',str(self.home/'notes')]
        if phase=='export':
            args.extend(['--output',str(self.home/'verified')])
        if approval:
            args.extend(['--approve',approval])
        env = dict(PATH='/usr/bin:/bin',HOME=str(self.home),TMPDIR=str(self.home))
        try:
            os.write(write,marker+b'\n')
            os.close(write)
            os.write(master,b'yes\n')
            proc = subprocess.run(args,env=env,stdin=slave,pass_fds=(read,send,receive),stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT,timeout=25)
        finally:
            for fd in (master,slave,read,send,receive):
                os.close(fd)
            server.join(timeout=3)
            self.assertFalse(server.is_alive())
        private = [marker,self.fake.session.encode(),base64.b64encode(USER.encode()+b':'+marker),*self.fake.grant_markers]
        self.fake.grant_markers.clear()
        self.assertFalse(any(m in proc.stdout or m in str((args,env)).encode() for m in private),'credential leak')
        self.assertFalse(b'/blobs/uploads/' in proc.stdout,'upload URL logged')
        self.last = proc.stdout
        for path in self.home.rglob('*'):
            if path.is_file():
                raw = path.read_bytes()
                self.assertFalse(any(m in raw for m in private),'credential on disk')
        self.assertFalse(self.errors)
        self.assertEqual(proc.returncode!=0,fail,proc.stdout.decode()[-900:])
        if not fail:
            return re.search(rb'} (sha256:[a-f0-9]{64})',proc.stdout)[1].decode()

    def apply(self,phase,mode='execute',fail=False):
        approved = self.cli(phase=phase)
        self.cli(mode,phase,approved,fail)

    def images(self):
        self.apply('images')
        self.assertNotIn(release.TAG,self.fake.registry)
        self.apply('images','resume')
        self.assertIn(release.TAG,self.fake.registry)

    def plan_data(self):
        return json.JSONDecoder().raw_decode('{'+self.last.decode().split('\n{',1)[1])[0]

    def test_pipe_pty_cli_delayed_actor_resume_and_no_duplicate(self):
        f = self.fake
        plan = self.cli()
        self.assertFalse(f.writes)
        f.hidden = True
        self.cli('execute','images',plan,True)
        self.assertEqual(len(f.writes),1)
        self.apply('images','resume',True)
        self.assertEqual(len(f.writes),1)
        f.hidden = False
        self.apply('images','resume')
        self.assertEqual(len(f.writes),1)
        self.apply('images','resume')
        self.assertIn(b'GHCR POST 202, session GET 204',self.last)
        self.assertIn(b'GHCR PUT 201, GET sha256:',self.last)
        self.assertIn(b'Verified GET /user/packages/container/step-ui new',self.last)
        self.assertNotIn(VERSION,f.registry)
        self.apply('images','resume')
        total = len(f.writes)
        self.apply('images','resume')
        self.assertEqual(len(f.writes),total)
        self.assertEqual(f.registry[VERSION],f.registry[release.TAG])
        self.assertEqual(f.registry[VERSION],(self.home/'material/oci/index.json').read_bytes())
        print('PASS local CLI, private pipe + PTY, delayed actor and read-only resume, single Git ref')
        f.visibility='private'
        self.cli(phase='draft',fail=True)
        f.visibility='public'
        f.linked=False
        self.cli(phase='draft',fail=True)
        f.linked=True
        f.anonymous=False
        self.cli(phase='draft',fail=True)
        f.anonymous=True
        f.lost=True
        self.apply('draft',fail=True)
        self.apply('draft','resume')
        self.apply('draft','resume')
        self.assertEqual(f.assets,{})
        self.assertEqual(sum(p==release.RELEASES for _,p,_,_ in f.writes),1)
        self.cli(phase='channels',fail=True)
        f.hidden = True
        self.apply('publish',fail=True)
        f.hidden = False
        self.apply('publish','resume')
        self.assertEqual(sum(m=='PATCH' for m,_,_,_ in f.writes),1)
        self.apply('channels')
        total = len(f.writes)
        self.apply('channels','resume')
        self.assertEqual(len(f.writes),total)
        for i,event in enumerate(f.access):
            if event=='write':
                self.assertEqual(f.access[i-3:i+2],['user','grant','user','write','user'])
        self.assertIn('write',f.access)
        self.assertTrue(set(f.registry)<=set(f.public_reads))
        self.assertIn(b'No independent per-request actor',self.last)
        print('PASS offline CLI, account before and after each registry write, fresh grants and no replay')
        print('PASS marker absent from argv, environment, output and surviving files, child process guard active')
        for tag in tags(VERSION)[1]:
            self.assertEqual(f.registry[tag],f.registry[VERSION])

    def test_scope_is_only_this_release_image_platforms_and_tags(self):
        root = self.home/'material'
        index = (root/'oci/index.json').read_bytes()
        api = service.Service(self.fake.token,REV,TREE,12345678,1)
        for version,image in [('4.0.1',release.IMAGE),(VERSION,release.IMAGE+'-other')]:
            with self.assertRaises(ValueError):
                api.bind_release(root,index,'images',image,version)
        for field in ('source','version','platform'):
            doc = json.loads(index)
            if field=='platform':
                doc['manifests'][1]['platform']['architecture'] = 's390x'
            else:
                doc['annotations']['org.opencontainers.image.'+field] = 'other'
            with self.assertRaises(ValueError):
                api.bind_release(root,encode(doc),'images',release.IMAGE,VERSION)
        for phase,allowed in [('images',{'v4.0.0','4.0.0'}),('channels',{'4.0','4','latest'})]:
            api.bind_release(root,index,phase,release.IMAGE,VERSION)
            self.assertEqual({ref for ref in api.targets if not ref.startswith('sha256:')},allowed)
            headers = {'Content-Type':oci.INDEX,'If-None-Match':'*'}
            for ref in {'4.0.1','other','4.0','4','latest','v4.0.0','4.0.0'}-allowed:
                with self.assertRaises(ValueError):
                    api.manifest_operation(ref,headers,sha(index))
            for ref in allowed:
                with self.assertRaises(ValueError):
                    api.manifest_operation(ref,headers,sha(b'other'))
        with self.assertRaisesRegex(ValueError,'wrong registry'):
            api.registry_request('PUT','https://ghcr.io/v2/other/step-ui/manifests/4',index,headers)

    def test_missing_package_scope_blocks_before_git_but_allows_export(self):
        self.fake.scopes = 'public_repo, read:packages'
        approval = self.cli()
        self.assertIn('write:packages required',self.plan_data()['blockers'])
        self.cli('execute','images',approval,True)
        self.cli('resume','images',approval,True)
        self.apply('export')
        self.assertFalse(self.fake.writes)
        self.assertFalse(list(self.home.glob(release.TAG+'.*')))
        self.assertEqual(len(JOBS),18)

    def test_grant_refusal_and_account_change_before_git(self):
        f = self.fake
        approved = self.cli()
        f.failure = 'grant'
        self.cli('execute','images',approved,True)
        self.assertTrue(self.plan_data()['blockers'])
        f.failure = None
        for wrong in (dict(WHO,id=42),dict(WHO,type='Bot'),dict(WHO,type='App')):
            f.user = wrong
            self.cli('resume','images',approved,True)
        self.assertFalse(f.writes)
        self.assertIsNone(f.tag)

    def test_account_changed_during_grant_stops_before_upload(self):
        f = self.fake
        f.failure = 'switch'
        self.apply('images',fail=True)
        self.assertEqual([path for _,path,_,_ in f.writes],[PROJECT+'/git/refs'])
        self.assertEqual(f.access[-3:],['user','grant','user'])
        self.assertFalse((self.home/(release.TAG+'.pending')).exists())

    def registry_failure(self,failure,expected):
        f = self.fake
        f.failure = failure
        self.apply('images',fail=True)
        writes = f.writes.copy()
        self.assertEqual(writes[-1][0],expected)
        f.failure,f.user,f.scopes = None,WHO,'public_repo, write:packages'
        self.apply('images','resume',True)
        self.assertEqual(self.plan_data()['mode'],'blocked')
        self.assertFalse(self.plan_data()['journal']['pending']['confirmed'])
        self.assertEqual(writes,f.writes)

    def test_post_account_change_despite_matching_owner_and_manifest(self):
        self.registry_failure('account','PUT')
        self.assertEqual(self.fake.package_owner,WHO)
        self.assertTrue(self.fake.created)

    def test_post_scope_lost(self):
        self.registry_failure('scope','POST')

    def test_upload_refused_despite_location(self):
        self.registry_failure('status','POST')

    def test_upload_session_missing(self):
        self.registry_failure('session','POST')

    def test_foreign_upload_location(self):
        self.registry_failure('location','POST')

    def test_ambiguous_upload_location(self):
        self.registry_failure('query','POST')

    def test_wrong_blob_response_digest(self):
        self.registry_failure('digest','PUT')

    def test_wrong_blob_readback(self):
        self.registry_failure('content','PUT')

    def test_unattributable_registry_response_stays_pending(self):
        f = self.fake
        f.hidden = True
        self.apply('images',fail=True)
        f.hidden = False
        approval = self.cli()
        before = self.plan_data()
        self.assertEqual(before['mode'],'reconcile by reads only')
        self.assertEqual(before['actions'],[])
        self.cli('resume','images',approval)
        self.cli('resume','images',approval,True)
        self.assertEqual(len(f.writes),1)
        approved = self.cli()
        self.assertNotEqual(approval,approved)
        self.assertEqual(self.plan_data()['mode'],'write')
        f.lost = True
        self.cli('resume','images',approved,True)
        pending = self.home/(release.TAG+'.pending')
        saved = pending.read_bytes(),pending.stat().st_mtime_ns
        denied = self.cli()
        plan = self.plan_data()
        self.assertNotEqual(approved,denied)
        self.assertTrue(plan['journal']['pending'])
        self.assertEqual(plan['actions'],[])
        self.assertIn('lost registry response',str(plan['blockers']))
        self.assertEqual(saved,(pending.read_bytes(),pending.stat().st_mtime_ns))
        self.cli('resume','images',denied,True)
        self.assertEqual(len(f.writes),2)
        print('PASS lost registry response, pending unchanged, zero actions, blocked hash, zero retries')

    def test_locked_journal_change_and_uncertain_source(self):
        import fcntl
        self.fake.hidden = True
        self.apply('images',fail=True)
        self.fake.hidden = False
        path = self.home/(release.TAG+'.pending')
        approval = self.cli()
        fd = os.open(self.home,os.O_DIRECTORY)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            self.cli('resume','images',approval,True)
        finally:
            os.close(fd)
        pending = json.loads(path.read_bytes())
        path.write_bytes(encode(dict(pending,time=pending['time']-1)))
        self.assertNotEqual(self.cli(),approval)
        self.assertFalse(self.plan_data()['blockers'])
        self.cli('resume','images',approval,True)
        path.write_bytes(encode(dict(pending,source=sha(b'other artifact'))))
        self.cli(fail=True)
        self.assertEqual(len(self.fake.writes),1)

    def test_lost_manifest_reply_blocks_despite_identical_readback(self):
        f = self.fake
        f.lose_manifest = True
        self.apply('images',fail=True)
        count = len(f.writes)
        ref = f.writes[-1][1].split('/')[-1]
        self.assertTrue(f.created)
        self.assertEqual(sha(f.registry[ref]),ref)
        self.apply('images','resume',True)
        plan = self.plan_data()
        self.assertEqual((plan['mode'],plan['actions']),('blocked',[]))
        self.assertTrue(plan['blockers'])
        self.assertFalse(plan['journal']['pending']['confirmed'])
        self.assertEqual(len(f.writes),count)

    def test_new_private_unlinked_package_stops_until_replanned(self):
        f = self.fake
        f.visibility = 'private'
        f.linked = False
        self.apply('images',fail=True)
        count = len(f.writes)
        self.assertEqual(sum('/manifests/' in p for _,p,_,_ in f.writes),1)
        saved = json.loads((self.home/(release.TAG+'.package')).read_bytes())
        self.assertEqual((saved['id'],saved['origin']),(f.package_id,'absent before first manifest'))
        self.assertEqual(saved['manifest'],f.writes[-1][1].split('/')[-1])
        for f.visibility,f.linked in [('private',True),('public',False)]:
            self.apply('images','resume',True)
            self.assertTrue(self.plan_data()['blockers'])
        f.linked = True
        f.package_id += 1
        self.apply('images','resume',True)
        f.package_id -= 1
        f.scopes = 'public_repo, read:packages'
        self.apply('images','resume',True)
        f.scopes = 'public_repo, write:packages'
        self.apply('images','resume')
        self.assertEqual(len(f.writes),count)
        self.apply('images','resume')
        self.assertIn(VERSION,f.registry)
        self.assertEqual(f.writes.count(f.writes[count-1]),1)
        print('PASS private or unlinked first package, zero subsequent writes until same public linked ID')

    def test_delayed_first_package_pin_is_local_only_and_cannot_follow_replacement(self):
        f = self.fake
        f.delay = True
        self.apply('images',fail=True)
        writes = f.writes.copy()
        pending = self.home/(release.TAG+'.pending')
        saved = self.home/(release.TAG+'.package')
        original = pending.read_bytes()
        self.assertFalse(saved.exists())
        f.delay = False
        f.package_id,f.visibility,f.linked = 415,'private',False
        approval = self.cli()
        plan = self.plan_data()
        self.assertIn('415',str(plan['actions']))
        self.assertIn('locally',plan['mode'])
        self.assertFalse(plan['blockers'])
        self.assertFalse(saved.exists())
        self.cli('execute','images',approval,True)
        f.package_id = 416
        self.cli('resume','images',approval,True)
        f.visibility,f.linked = 'public',True
        self.cli('resume','images',approval,True)
        self.assertFalse(saved.exists())
        self.assertEqual(pending.read_bytes(),original)
        f.package_id,f.visibility,f.linked = 415,'private',False
        self.cli('resume','images',approval)
        evidence = json.loads(saved.read_bytes())
        self.assertEqual((evidence['id'],evidence['origin']),(415,'absent before first manifest'))
        self.assertEqual(evidence['manifest'],json.loads(original)['confirmed'][2])
        self.assertEqual(pending.read_bytes(),original)
        self.cli('resume','images',approval,True)
        for f.package_id,f.visibility,f.linked in [(415,'private',True),(415,'public',False),(416,'public',True)]:
            self.apply('images','resume',True)
            self.assertTrue(self.plan_data()['blockers'])
            self.assertEqual(pending.read_bytes(),original)
            self.assertEqual(json.loads(saved.read_bytes()),evidence)
        f.package_id = 415
        self.apply('images','resume')
        self.assertFalse(pending.exists())
        self.assertEqual(f.writes,writes)
        f.package_id = 416
        self.apply('images','resume',True)
        self.assertEqual(f.writes,writes)
        f.package_id = 415
        self.apply('images','resume')
        self.assertIn(VERSION,f.registry)
        self.assertEqual(f.writes.count(writes[-1]),1)
        print('PASS 404 then local pin 415 with pending, 416 refused, public 415 reconciled without replay')

    def test_delayed_id_requires_matching_source_acceptance_and_first_manifest(self):
        f = self.fake
        f.delay = True
        self.apply('images',fail=True)
        writes = f.writes.copy()
        f.delay,f.visibility = False,'private'
        pending = self.home/(release.TAG+'.pending')
        record = json.loads(pending.read_bytes())
        approval = self.cli()
        self.assertFalse(self.plan_data()['blockers'])
        for change in (dict(id=42),dict(scope='read:packages'),dict(status=202),dict(digest=sha(b'other')),
                       dict(conditions={'If-None-Match':'*'})):
            pending.write_bytes(encode(dict(record,accepted=record['accepted']|change)))
            self.apply('images','resume',True)
        pending.write_bytes(encode(dict(record,source=sha(b'wrong run'))))
        self.cli('resume','images',approval,True)
        pending.write_bytes(encode(dict(record,key=sha(b'other request'))))
        self.apply('images','resume',True)
        self.assertTrue(pending.exists())
        self.assertFalse((self.home/(release.TAG+'.package')).exists())
        self.assertEqual(f.writes,writes)

    def test_existing_package_never_treated_as_new(self):
        f = self.fake
        f.created = True
        for f.visibility,f.linked in [('private',True),('public',False)]:
            self.apply('images',fail=True)
        self.assertFalse(f.writes)
        f.linked = True
        self.apply('images')
        saved = json.loads((self.home/(release.TAG+'.package')).read_bytes())
        self.assertEqual(saved['origin'],'existing')
        self.assertIn(VERSION,f.registry)
        f.delay = True
        self.apply('images','resume',True)
        self.assertIn('recorded package ID',str(self.plan_data()['blockers']))

    def test_channel_anonymous_read_is_required_on_recovery_and_noop(self):
        f = self.fake
        self.images()
        self.apply('draft')
        self.apply('publish')
        first,second,latest = tags(VERSION)[1]
        f.unavailable = first
        approval = self.cli(phase='channels')
        self.cli('execute','channels',approval,True)
        count = len(f.writes)
        self.assertNotIn(second,f.registry)
        self.assertNotIn(latest,f.registry)
        self.cli(phase='channels',fail=True)
        self.cli('resume','channels',approval,True)
        self.assertEqual(len(f.writes),count)
        f.unavailable = None
        self.apply('channels','resume')
        self.assertEqual(len(f.writes),count)
        f.unavailable = first
        self.cli(phase='channels',fail=True)
        f.unavailable = None
        self.apply('channels','resume')
        self.assertEqual(len(f.writes),count+2)
        self.assertEqual(f.writes.count(f.writes[count-1]),1)
        f.public_reads.clear()
        self.cli(phase='channels')
        self.assertEqual(self.plan_data()['actions'],[])
        self.assertTrue(set(tags(VERSION)[1]) <= set(f.public_reads))
        for f.unavailable in tags(VERSION)[1]:
            self.cli(phase='channels',fail=True)
        self.assertEqual(len(f.writes),count+2)
        print('PASS anonymous 4.0 outage, no 4/latest writes, one PUT per channel, all three read on noop')

    def test_draft_refuses_attachments_and_changed_author(self):
        f = self.fake
        self.images()
        self.apply('draft')
        approved = self.cli(phase='publish')
        count = len(f.writes)
        f.assets['unexpected'] = b'private'
        self.cli('execute','publish',approved,True)
        f.assets.clear()
        f.item['author'] = dict(WHO,id=42)
        self.cli('execute','publish',approved,True)
        f.item['author'] = WHO
        self.assertEqual(len(f.writes),count)
        self.cli('execute','publish',approved)
        self.assertEqual(len(f.writes),count+1)
        self.assertEqual(f.writes[-1][0],'PATCH')

    def test_first_manifest_owner_and_stable_package_id(self):
        f = self.fake
        f.package_owner = dict(WHO,id=42)
        self.apply('images',fail=True)
        count = len(f.writes)
        self.assertIn('/manifests/sha256:',f.writes[-1][1])
        self.assertEqual(sum('/manifests/' in path for _,path,_,_ in f.writes),1)
        f.package_owner = WHO
        f.delay = True
        self.apply('images','resume',True)
        f.delay = False
        self.apply('images','resume')
        self.assertEqual(len(f.writes),count)
        f.package_id += 1
        self.apply('images','resume',True)
        self.assertEqual(len(f.writes),count)

    def test_conflict_and_no_actor(self):
        f = self.fake
        f.hidden = True
        self.apply('images',fail=True)
        f.hidden = False
        f.events[0]['actor'] = dict(WHO,id=45)
        self.apply('images','resume',True)
        f.events[0]['actor'] = WHO
        f.events.append(dict(f.events[0],id='101'))
        self.apply('images','resume',True)
        f.tag['object']['sha'] = 'c'*40
        self.cli(fail=True)
        self.assertEqual(len(f.writes),1)

    def test_identity_change_and_stale_approval(self):
        plan = self.cli()
        self.cli('execute','images',sha(b'other plan'),True)
        self.assertFalse(self.fake.writes)
        self.fake.change_actor = True
        self.cli('execute','images',plan,True)
        self.assertEqual(len(self.fake.writes),1)
        self.assertTrue((self.home/(release.TAG+'.pending')).is_file())

    def test_only_new_events_in_the_request_window_count(self):
        f = self.fake
        f.event('CreateEvent',dict(ref_type='tag',ref=release.TAG))
        f.events[0]['created_at'] = '2000-01-01T00:00:00Z'
        self.apply('images')
        self.assertEqual(len(f.events),2)
        f.events[1]['created_at'] = '2000-01-01T00:00:00Z'
        api = service.Service(f.token,REV,TREE,12345678,1)
        api.events = lambda:(2_000_000_000,f.events)
        with self.assertRaisesRegex(ValueError,'wrong event time'):
            api.event(dict(kind='tag',ids=['100'],time=1_999_999_999,repo=45))

    def test_refusals(self):
        f = self.fake
        for record,key,value in [(f.run,'head_branch','feature'),(f.run,'conclusion','failure'),
                                 (f.run,'run_attempt',2),(f.jobs[0],'run_attempt',2),
                                 (f.jobs[1],'conclusion','skipped'),(f.artifact,'expired',True),
                                 (f.artifact,'digest',sha(b'other')),(f.artifact,'name','candidate-1')]:
            old = record[key]
            record[key] = value
            self.cli(fail=True)
            record[key] = old
        f.user = dict(WHO,type='Bot')
        self.cli(fail=True)
        f.user = WHO
        f.master = 'f'*40
        self.cli(fail=True)
        self.assertFalse(f.writes)

    def test_export_is_private_and_never_replaces_files(self):
        self.apply('export')
        target = self.home/'verified'
        self.assertEqual(target.stat().st_mode & 0o077,0)
        self.assertEqual(len(list((target/'material/assets').iterdir())),7)
        self.apply('export',fail=True)
        self.assertFalse(self.fake.writes)

    def test_existing_version_and_channel_conflicts(self):
        f = self.fake
        self.images()
        original = f.registry[VERSION]
        wrong = json.loads(original)
        wrong['annotations']['org.opencontainers.image.version'] = '99.0.0'
        f.registry[VERSION] = encode(wrong)
        count = len(f.writes)
        self.cli(fail=True)
        f.registry[VERSION] = original
        class Channel:
            def get(self,*args):
                return encode(wrong)
        for version in ('99.0.0',VERSION+'-dev',VERSION+'-rc.1',VERSION):
            wrong['annotations']['org.opencontainers.image.version'] = version
            wrong['extra'] = True
            with self.assertRaises(ValueError):
                release.channels(Channel(),original,Channel())
        self.assertEqual(len(f.writes),count)

    def test_local_image_only_trial(self):
        body = release.release_text('Test')
        self.assertNotIn('trial',body)
        self.assertIn(release.IMAGE+':'+release.VERSION,body)
        with self.assertRaises(ValueError):
            release.release_text('See compose.trial.yml')
        a,b = release.trial('1'),release.trial('2')
        self.assertEqual(a['assets'],[])
        self.assertEqual(b['assets'],[])
        self.assertEqual(a['body'].count(a['image']),1)
        self.assertEqual(a['body'].replace(a['image'],b['image']),b['body'])
        self.assertIn('smallstep/step-ca:',a['body'])
        self.assertNotIn('.tar',a['body'])
        with self.assertRaises(ValueError):
            release.trial('latest')

    def test_rehashed_installer_and_unsafe_tar(self):
        root = self.home/'material'
        folder = root/'assets'
        path = next(folder.glob('*.tar'))
        original = path.read_bytes()
        dest = self.home/'unpack'
        material.unpack(io.BytesIO(original),dest)
        self.assertEqual((dest/'setup.sh').stat().st_mode & 0o777,0o755)
        (dest/'scripts/preflight.py').write_text('# replaced')
        with path.open('wb') as out:
            material.pack(dest,out)
        for directory in (folder,root):
            files = {f.relative_to(directory).as_posix():f for f in directory.rglob('*')
                     if f.is_file() and f!=directory/'SHA256SUMS'}
            (directory/'SHA256SUMS').write_bytes(material.sums(files))
        with self.assertRaisesRegex(ValueError,'installer archive changed'):
            material.verify(root,REV,TREE,RUN)
        for i,name in enumerate(('../escape','/absolute','setup.sh','link')):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf,mode='w') as archive:
                entry = tarfile.TarInfo(name)
                if name=='link':
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = 'target'
                archive.addfile(entry)
            buf.seek(0)
            with self.assertRaises(ValueError):
                material.unpack(buf,self.home/str(i))

    def test_material_tamper(self):
        root = self.home/'material'
        for path in (root/'source.json', root/'oci/index.json', root/'amd64/ui.cdx.json',
                     next((root/'assets').glob('*.tar')),next((root/'oci/blobs/sha256').iterdir())):
            old = path.read_bytes()
            path.write_bytes(old+b'!')
            with self.assertRaises(ValueError):
                material.verify(root,REV,TREE,RUN)
            path.write_bytes(old)
        index = json.loads((root/'oci/index.json').read_bytes())
        index['manifests'].pop()
        with self.assertRaises(ValueError):
            oci.validate(encode(index),lambda d,k:(root/'oci'/blob(d)).read_bytes(),VERSION)
        for v in [VERSION+'-dev',VERSION+'-rc.1']:
            with self.assertRaises(ValueError):
                tags(v)


if __name__=='__main__':
    local_cli()
