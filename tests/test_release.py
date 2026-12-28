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
from urllib.parse import urlsplit, parse_qs
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts/distribution'))
import material
import oci
import release
import service
import transport
import policy
from policy import SOURCE, tags
VERSION = policy.VERSION
from oci import encode,sha,descriptor,blob
from service import PROJECT,REPO,USER,UID

# Independent fixture for the manual workflow, plus a service-generated Receipt job.
JOBS = set('server panel config installers lint bootstrap controls installation browser stage material'.split()) | {
    'Release rehearsal / baseline','Release rehearsal / transition','Release rehearsal / migration',
    'UI archive and isolated issuer trial (amd64)','UI archive and isolated issuer trial (arm64)',
    'Installation / amd64','Installation / arm64',
}

REV,TREE,RUN = 'a'*40,'b'*40,'12345678-1'
WHO = dict(node_id='user-node',login=USER,id=UID,type='User')
REPOSITORY = dict(node_id='repo-node',id=45,owner=WHO,full_name=REPO,default_branch='master',permissions={'push':True},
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
        self.hidden = self.lost = False
        self.lose_manifest = False
        self.created = True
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
        self.grant_markers = []

    def event(self,kind,payload):
        self.events.append(dict(type=kind,id=str(100+len(self.events)),repo=dict(id=45,name=REPO),
                          created_at=datetime.now(timezone.utc).isoformat(timespec='seconds'),actor=WHO,payload=payload))

    def route(self, method, url, headers, data):
        auth = headers.get("Authorization","")
        loc = urlsplit(url)
        path = loc.path
        args = parse_qs(loc.query)
        writing = method not in ('GET','HEAD')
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
            assert push==writing
            if writing:
                self.access.append('write')
                if self.failure=='actor':
                    self.user = dict(WHO,type='App')
                if self.failure=='scope':
                    self.scopes = 'public_repo, read:packages'
                if self.failure=='account' and '/manifests/' in path:
                    self.user = dict(WHO,id=42)
            if method=='POST':
                assert path.endswith('/blobs/uploads/') and args=={'digest':[sha(data)]}
                if self.failure in ('status','session','location','query'):
                    location = {'location':'https://other.invalid/', 'query':path+'123?digest=other'}.get(self.failure,path+'123?_state='+self.session)
                    return (403 if self.failure=='status' else 202),{'Location':location},b''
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
            if method=='HEAD':
                size = len(self.registry[ref]) + int(self.failure=='size')
                return 200,{'Docker-Content-Digest':ref,'Content-Length':str(size)},b''
            if self.failure=='hidden' and not any('/manifests/' in path for _,path,_,_ in self.writes):
                return 404,{},b'BLOB_UNKNOWN'
            raw = self.registry[ref] if self.failure!='content' else b'changed'
            return 200,{'Docker-Content-Digest':sha(raw)},raw
        if url==release.COMPOSE_URL:
            assert not auth
            return 200,{},(ROOT/'compose.yml').read_bytes()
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
        if path=='/graphql':
            assert method=='POST' and loc.netloc=='api.github.com'
            body = json.loads(data)
            assert body['query'].count('createRef(')==1
            for field in ('CreateRefInput!', 'clientMutationId','prefix','name','target','__typename',
                          'oid','repository','id','nameWithOwner','owner','login','on User','databaseId','isViewer'):
                assert field in body['query']
            nonce = body['variables']['input']['clientMutationId']
            assert re.fullmatch('[a-f0-9]{32}',nonce)
            assert body['variables']==dict(input=dict(repositoryId='repo-node',name='refs/tags/v4.0.1',
                                                      oid=REV,clientMutationId=nonce))
            self.tag = dict(ref='refs/tags/v4.0.1',object=dict(type='commit',sha=REV))
            self.event('CreateEvent',dict(ref_type='tag',ref=release.TAG))
            viewer = dict(__typename='User',login=USER,id='user-node',databaseId=UID,isViewer=True)
            repo = dict(id='repo-node',nameWithOwner=REPO,owner=viewer)
            ref = dict(prefix='refs/tags/',name='v4.0.1',target=dict(__typename='Commit',oid=REV),repository=repo)
            result = dict(data=dict(createRef=dict(clientMutationId=nonce,ref=ref)))
            if hasattr(self,'mutate'):
                self.mutate(result)
            return getattr(self,'status',200),{},result
        assert path.startswith(PROJECT)
        key = path[len(PROJECT):]
        if path==release.REF:
            return (200,{},self.tag) if self.tag else (404,{},{})
        if key=='/releases' and writing:
            self.item = dict(json.loads(data),author=WHO,id=22)
            return 201,{},self.item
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
        return [dict(id=i,name=k) for i,k in enumerate(self.assets,1)]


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
        self.assertEqual(policy.VERSION,'4.0.1')
        self.assertEqual(release.trial('2')['image'],'localhost/step-ui:'+policy.VERSION)
        examples = [ROOT/'compose.yml', *ROOT.glob('samples/compose*.yml'),
                    *ROOT.glob('migration/3.3.0/compose*.yml')]
        self.assertEqual(len(examples), 6)
        for file in examples:
            self.assertEqual(file.read_text().splitlines()[0],'x-ui: &ui '+release.IMAGE+':'+VERSION)


def mutation_wire(code,method,url,data,headers):
    """Exercise HTTPConnection.request and HTTPResponse on a socket double."""
    class Wire(io.BytesIO):
        def sendall(self,chunk):
            if code==-2 and chunk==data:
                raise BrokenPipeError

        def makefile(self,mode):
            return self

        def readline(self,*args):
            if code==-4 and self.tell():
                raise TimeoutError
            return super().readline(*args)

    def connect(connection):
        if code==-1:
            raise ConnectionRefusedError
        status = b'403 Forbidden' if code in (-3,-4) else b'200 OK'
        reply = b'HTTP/1.1 '+status+b'\r\nContent-Length: 100\r\n\r\n{'
        connection.sock = Wire(reply if code else b'')

    with patch.object(transport.http.client.HTTPSConnection,'connect',connect):
        return transport.request(method,url,data,headers)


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
        if code<=0:
            if url!=service.API+'/graphql':
                raise ConnectionError('lost response')
            return mutation_wire(code,method,url,data,headers)
        return code,h,replies.read(size)
    service.request = local
    release.checkout = lambda:(REV,TREE)
    def audit(event,args):
        if event.startswith('socket.') or event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn'):
            raise RuntimeError('network or child process')
    sys.addaudithook(audit)
    release.main()


class Operator(unittest.TestCase):
    def setUp(self):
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
                    if (f.lost and method in ('POST','PUT','PATCH')) or (
                            f.lose_manifest and method=='PUT' and '/manifests/' in url):
                        f.lost = f.lose_manifest = False
                        code,h,b = getattr(f,'wire_error',0),{},b''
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
        self.assertIn(release.TAG,self.fake.registry)

    def plan_data(self):
        return json.JSONDecoder().raw_decode('{'+self.last.decode().split('\n{',1)[1])[0]

    def test_create_ref_approval_binds_repository_node(self):
        plan = self.cli()
        original = REPOSITORY['node_id']
        try:
            REPOSITORY['node_id'] = 'another-node'
            self.cli('execute','images',plan,True)
            self.assertIn(b'blocked or unapproved plan',self.last)
            self.assertFalse(self.fake.writes)
        finally:
            REPOSITORY['node_id'] = original

    def test_create_ref_transport_boundary(self):
        # Even an unrelated matching ref and event must not rescue a failed send.
        for code,stage in [(-1,'connect'),(-2,'send body'),(-3,'403 body'),(-4,'403 headers'),
                           (-5,'200 body'),(0,'disconnected before status')]:
            with self.subTest(stage=stage):
                self.setUp()
                f = self.fake
                f.lost,f.wire_error = True,code
                self.apply('images',fail=True)
                path = self.home/(release.TAG+'.pending')
                recoverable = code in (-5,0)
                self.assertEqual(json.loads(path.read_bytes())['outcome'],
                                 'lost' if recoverable else 'unverified')
                self.apply('images','resume',fail=not recoverable)
                self.assertEqual(path.exists(),not recoverable)
                self.assertEqual((self.home/(release.TAG+'.tag')).exists(),recoverable)
                self.assertEqual([p for _,p,_,_ in f.writes],['/graphql'])

    def test_create_ref_lost_with_changed_account(self):
        f = self.fake
        f.lost = f.change_actor = True
        self.apply('images',fail=True)
        f.user = WHO
        self.apply('images','resume',True)
        self.assertEqual(len(f.writes),1)
        self.assertTrue((self.home/(release.TAG+'.pending')).is_file())

    def test_create_ref_without_event(self):
        f = self.fake
        f.hidden = True
        self.images()
        self.assertEqual(sum(p=='/graphql' for _,p,_,_ in f.writes),1)
        path = self.home/(release.TAG+'.tag')
        receipt = json.loads(path.read_bytes())
        self.assertEqual(receipt['proof']['clientMutationId'],receipt['mutation'])
        self.assertEqual(receipt['nodes'],['repo-node','user-node'])
        owner = receipt['proof']['ref']['repository']['owner']
        self.assertIs(owner['isViewer'],True)
        self.cli()
        owner['isViewer'] = False
        path.write_bytes(encode(receipt))
        self.cli(fail=True)

    def test_create_ref_hard_refusals_survive_resume(self):
        for field,value in [('errors',[{}]),('nonce','other'),('missing',None),('prefix','refs/heads/'),
                            ('name','v4.0.0'),('target.__typename','Tag'),('target.oid','0'*40),
                            ('repository.id','wrong'),('repository.nameWithOwner','wrong'),
                            ('owner.id','wrong'),('owner.databaseId',1),('owner.__typename','Bot'),
                            ('owner.login','other'),('owner.isViewer',False),('owner.isViewer',1),
                            ('rest',None),('actor',None),('delete',None),('status',403),('account',None)]:
            with self.subTest(field=field,value=value):
                self.setUp()
                f = self.fake
                def change(result):
                    payload = result['data']['createRef']
                    ref = payload['ref']
                    if field=='errors':
                        result['errors'] = value
                    elif field=='nonce':
                        payload['clientMutationId'] = value
                    elif field=='missing':
                        del ref['repository']['owner']['isViewer']
                    elif field=='rest':
                        f.tag['object']['type'] = 'tag'
                    elif field=='actor':
                        f.events[0]['actor'] = dict(WHO,id=99)
                    elif field=='delete':
                        f.events[0]['type'] = 'DeleteEvent'
                    elif field=='status':
                        f.status = value
                    elif field=='account':
                        f.user = dict(WHO,node_id='other')
                    else:
                        group,_,key = field.rpartition('.')
                        {'':ref,'target':ref['target'],'repository':ref['repository'],
                         'owner':ref['repository']['owner']}[group][key] = value
                f.mutate = change
                self.apply('images',fail=True)
                f.user = WHO
                f.tag['object']['type'] = 'commit'
                f.events[0].update(type='CreateEvent',actor=WHO)
                self.apply('images','resume',True)
                self.assertEqual([p for _,p,_,_ in f.writes],['/graphql'])
                self.assertTrue((self.home/(release.TAG+'.pending')).is_file())
                self.assertFalse((self.home/(release.TAG+'.tag')).exists())

    def test_pipe_pty_cli_delayed_actor_resume_and_no_duplicate(self):
        f = self.fake
        plan = self.cli()
        self.assertFalse(f.writes)
        f.hidden = f.lost = True
        self.cli('execute','images',plan,True)
        self.assertEqual(len(f.writes),1)
        self.apply('images','resume',True)
        self.assertEqual(len(f.writes),1)
        f.hidden = False
        self.apply('images','resume')
        self.assertEqual(len(f.writes),1)
        self.apply('images','resume')
        receipt = json.loads((self.home/(release.TAG+'.tag')).read_bytes())
        self.assertEqual((receipt['actor'],receipt['proof']['event']),([USER,UID],f.events[0]['id']))
        self.assertIn(b'GHCR POST 201 and HEAD',self.last)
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
        for version,image in [('4.0.0',release.IMAGE),(VERSION,release.IMAGE+'-other')]:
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
        for phase,allowed in [('images',{'v4.0.1','4.0.1'}),('channels',{'4.0','4','latest'})]:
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
        self.assertEqual([path for _,path,_,_ in f.writes],['/graphql'])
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
        self.registry_failure('digest','POST')

    def test_wrong_blob_readback(self):
        self.registry_failure('content','PUT')

    def test_unattributable_registry_response_stays_pending(self):
        f = self.fake
        f.hidden = f.lost = True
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
        self.assertEqual(f.writes[-1][0],'POST')
        self.assertIn(f.writes[-1][2][0],f.registry)
        print('PASS lost registry response, pending unchanged, zero actions, blocked hash, zero retries')

    def test_locked_journal_change_and_uncertain_source(self):
        import fcntl
        self.fake.hidden = self.fake.lost = True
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

    def test_no_package(self):
        self.fake.created = False
        self.apply('images',fail=True)
        self.assertFalse(self.fake.writes)

    def test_matching_git_ref_without_actor_receipt(self):
        self.fake.tag = dict(ref='refs/tags/'+release.TAG,object=dict(type='commit',sha=REV))
        self.apply('images',fail=True)
        self.assertFalse(self.fake.writes)

    def test_wrong_upload_actor(self):
        self.registry_failure('actor','POST')

    def test_wrong_blob_size(self):
        self.registry_failure('size','POST')

    def test_blob_visible_only_after_manifest(self):
        self.fake.failure='hidden'
        self.images()
        uploads = [digest[0] for _,_,digest,_ in self.fake.writes if digest]
        self.assertTrue(uploads)
        self.assertEqual(len(uploads),len(set(uploads)))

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
        self.cli(fail=True)
        self.assertFalse(f.writes)
        f.package_owner = WHO
        self.images()
        count = len(f.writes)
        f.package_id += 1
        self.apply('images','resume',True)
        self.assertEqual(len(f.writes),count)

    def test_conflict_and_no_actor(self):
        f = self.fake
        f.hidden = f.lost = True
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

    def test_advance_anchored_channels_preserves_old_fixed_labels(self):
        f = self.fake
        self.images()
        self.apply('draft')
        self.apply('publish')
        old = '4.0.0'
        index = json.loads(f.registry[VERSION])
        index['annotations']['org.opencontainers.image.version'] = old
        for entry in index['manifests']:
            manifest = json.loads(f.registry[entry['digest']])
            cfg = json.loads(f.registry[manifest['config']['digest']])
            oci.labels(cfg)['org.opencontainers.image.version'] = old
            raw = encode(cfg)
            f.registry[sha(raw)] = raw
            manifest['config'] = descriptor(raw,oci.CONFIG)
            raw = encode(manifest)
            f.registry[sha(raw)] = raw
            entry.update(descriptor(raw,oci.MANIFEST))
        fixed,moving = tags(old)
        for tag in (*fixed,*moving):
            f.registry[tag] = encode(index)
        count = len(f.writes)
        self.apply('channels')
        self.assertEqual([path.split('/')[-1] for _,path,_,_ in f.writes[count:]],list(moving))
        for tag in fixed:
            self.assertEqual(f.registry[tag],encode(index))
        for tag in moving:
            self.assertEqual(f.registry[tag],f.registry[VERSION])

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
        self.assertIn(release.COMPOSE_URL,body)
        self.assertIn('/blob/v4.0.1/docs/migration.md',body)
        self.assertNotIn('```',body)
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
