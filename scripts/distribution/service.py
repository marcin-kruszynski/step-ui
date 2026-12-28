"""Fixed GitHub and GHCR endpoints. No credential helpers, implicit retries or write redirects."""
from base64 import b64encode
import http.client
import io
import secrets
import json
import os
import stat
from datetime import datetime
from email.utils import parsedate_to_datetime
import re
from urllib.parse import urlencode, urlsplit
import zipfile

from oci import sha, encode
from policy import require, REPO, VERSION, tags, publication
from transport import request, Registry
import material
import oci

USER = 'marcin-kruszynski'
UID = 3131341
API = 'https://api.github.com'
PROJECT = '/repos/'+REPO
PACKAGE = '/user/packages/container/step-ui'
REGISTRY = 'https://ghcr.io/v2/'+REPO+'/'
CREATE_REF = """mutation CreateTag($input: CreateRefInput!) {
  createRef(input: $input) {
    clientMutationId
    ref {
      prefix name target { __typename oid }
      repository { id nameWithOwner owner { __typename login ... on User { databaseId id isViewer } } }
    }
  }
}"""
WORKFLOW = '.github/workflows/ci.yml'
# This approval is deliberately narrower than the general stable-version policy.
FIXED = ('v4.0.1','4.0.1')
MOVING = ('4.0','4','latest')
JOBS = set('server panel config installers lint bootstrap controls installation browser stage material'.split())
JOBS.update('Release rehearsal / '+j for j in ('baseline','transition','migration'))
for arch in ('amd64','arm64'):
    JOBS.update(('UI archive and isolated issuer trial ('+arch+')','Installation / '+arch))


def owner(who):
    require((who['login'],who['id'],who['type'])==(USER,UID,'User'), 'unexpected account')


def credential(fd):
    """Read one private pipe, then close it. Stdin is reserved for the operator."""
    require(fd>2 and stat.S_ISFIFO(os.fstat(fd).st_mode), 'use a private pipe on a separate descriptor')
    with os.fdopen(fd, 'r', encoding='ascii') as stream:
        token = stream.readline(256).rstrip('\r\n')
    require(re.fullmatch(r'ghp_[A-Za-z0-9]{36,200}',token), 'classic personal token required')
    return token


def download(url, headers):
    for _ in range(5):
        code,h,body = request('GET',url,None,headers)
        if code==200:
            return body
        require(code in (301,302,303,307,308), 'download failed')
        url = h['Location']
        require(urlsplit(url).scheme=='https', 'insecure redirect')
        headers = {}
    raise ValueError('redirect chain')


class Service:
    def __init__(self, token, revision, tree, run, attempt):
        publication(VERSION)
        self.token = token
        self.rev, self.tree = revision,tree
        self.run, self.attempt = run,attempt
        self.run_id = f'{run}-{attempt}'
        self.journal = None
        self.tag_proof = None
        self.nodes = None
        self.repo_id = None
        self.run_path = PROJECT+f'/actions/runs/{run}'
        self.registry = Registry(REGISTRY,self.registry_request, single_post=True)
        self.targets = {}
        self.blobs = set()

    def bind_release(self, root, index, phase, image, version):
        """Bind writes to the verified image graph and the current phase."""
        publication(version)
        require(version==VERSION=='4.0.1' and tags(version)==(FIXED,MOVING)
                and (USER,UID)==('marcin-kruszynski',3131341)
                and REPO=='marcin-kruszynski/step-ui' and image=='ghcr.io/'+REPO
                and REGISTRY=='https://ghcr.io/v2/'+REPO+'/' and PROJECT=='/repos/'+REPO,
                'outside approved registry release')
        doc = json.loads(index)
        require(doc['annotations']['org.opencontainers.image.version']==version and
                doc['annotations']['org.opencontainers.image.source']=='https://github.com/'+REPO and
                [m['platform'] for m in doc['manifests']]==[
                    dict(os='linux',architecture=a) for a in ('amd64','arm64')], 'wrong registry index')
        self.phase = phase
        target = sha(index)
        self.targets = {}
        self.blobs = set()
        if phase=='images':
            self.targets = {ref:(oci.INDEX,target) for ref in (*FIXED,target)}
            for entry in doc['manifests']:
                ref = entry['digest']
                raw = (root/'oci'/oci.blob(ref)).read_bytes()
                require(sha(raw)==ref,'changed platform manifest')
                self.targets[ref] = (oci.MANIFEST,ref)
                manifest = json.loads(raw)
                self.blobs.update(obj['digest'] for obj in [manifest['config'],*manifest['layers']])
        elif phase=='channels':
            self.targets = {ref:(oci.INDEX,target) for ref in MOVING}

    @property
    def auth(self):
        return {'Authorization':'Bearer '+self.token}

    def api(self, path, optional=False, anonymous=False):
        status,headers,raw = request('GET',API+path,None,{} if anonymous else self.auth)
        if optional and status==404:
            return None
        require(status==200 and 'rel="next"' not in headers.get('Link',''), 'API response or pagination')
        return json.loads(raw)

    def identity(self):
        status,h,body = request('GET',API+'/user',None,self.auth)
        require(status==200, 'identity unavailable')
        user = json.loads(body)
        owner(user)
        require(user['node_id']==self.nodes[1],'personal account node changed')
        scopes = {s.strip() for s in h.get('X-OAuth-Scopes','').split(',')}
        require(scopes.intersection({'read:packages','write:packages'}) and scopes.intersection({'public_repo','repo'}), 'missing personal scopes')
        self.can_push = 'write:packages' in scopes

    def ready(self):
        repo = self.api(PROJECT)
        owner(repo['owner'])
        nodes = (repo['node_id'],repo['owner']['node_id'])
        require(all(isinstance(n,str) and n.strip() for n in nodes) and nodes[0]!=nodes[1]
                and self.nodes in (None,nodes),'repository or owner node changed')
        self.nodes = nodes
        require(self.repo_id in (None,repo['id']) and repo['full_name']==REPO
                and repo['default_branch']=='master' and repo['permissions']['push']
                and not repo['archived'] and not repo['private'], 'repository not ready')
        head = self.api(PROJECT+'/commits/master')
        require(head['sha']==self.rev and head['commit']['tree']['sha']==self.tree, 'master changed')
        run = self.api(self.run_path)
        require((run['id'],run['run_attempt'],run['event'],run['head_branch'],run['head_sha'],
                 run['status'],run['conclusion'],run['path'])==
                (self.run,self.attempt,'workflow_dispatch','master',self.rev,'completed','success',WORKFLOW)
                and run['repository']['id']==run['head_repository']['id']==repo['id'], 'wrong workflow run')
        self.identity()
        self.repo_id = repo['id']
        return self.repo_id

    def read_package(self):
        item = self.api(PACKAGE,optional=True)
        if item is None:
            return None
        owner(item['owner'])
        require(item['name']=='step-ui' and item['package_type']=='container' and
                type(item['id']) is int and item['id']>0 and item['visibility'] in ('public','private'),
                'unexpected package')
        repo = item.get('repository')
        if repo is not None:
            require(repo['id']==self.repo_id and repo['full_name']==REPO,'package repository changed')
        return dict(id=item['id'],repository=self.repo_id if repo else None,visibility=item['visibility'])

    def manifest_effect(self, prior, ref, media, digest):
        require(prior and prior==self.package_state==self.read_package() and
                prior['repository'] and prior['visibility']=='public','public linked package changed')
        if media==oci.MANIFEST:
            manifest = json.loads(self.registry.get(ref,media))
            for obj in [manifest['config'],*manifest['layers']]:
                raw = self.registry.get(obj['digest'],obj['mediaType'])
                require(len(raw)==obj['size'],'platform blob size')
        if ref in FIXED+MOVING:
            require(media==oci.INDEX and sha(self.anonymous().get(ref,media))==digest,
                    'anonymous channel verification')
            print('Verified anonymous channel',ref,digest)

    def acquire(self, root):
        repo_id = self.ready()
        jobs = self.api(self.run_path+f'/attempts/{self.attempt}/jobs?per_page=100')
        names = {j['name'] for j in jobs['jobs']}
        require(len(names)==len(jobs['jobs'])==jobs['total_count']==len(JOBS)+1 and JOBS<names, 'incomplete jobs')
        for job in jobs['jobs']:
            require((job['run_id'],job['run_attempt'],job['head_sha'],job['status'],job['conclusion'])==
                    (self.run,self.attempt,self.rev,'completed','success'), 'unsuccessful job or mixed attempt')
        receipt, = names-JOBS
        match = re.fullmatch(r'Receipt ([1-9][0-9]*) (?:sha256:)?([a-f0-9]{64}) ([a-f0-9]{64})',receipt)
        require(match,'no service receipt')
        ident,archive,content = match.groups()
        path = PROJECT+'/actions/artifacts/'+ident
        artifact = self.api(path)
        workflow = artifact['workflow_run']
        require(artifact['id']==int(ident) and artifact['name']=='release-'+self.run_id and not artifact['expired']
                and artifact['digest']=='sha256:'+archive and workflow['id']==self.run
                and workflow['head_sha']==self.rev and workflow['head_branch']=='master'
                and workflow['repository_id']==workflow['head_repository_id']==repo_id, 'wrong artifact')
        raw = download(API+path+'/zip',self.auth)
        require(sha(raw)=='sha256:'+archive, 'artifact ZIP mismatch')
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            require(z.namelist()==['release.tar'] and z.infolist()[0].file_size<2**31, 'artifact layout')
            data = z.read('release.tar')
        require(sha(data)=='sha256:'+content, 'handoff digest')
        material.unpack(io.BytesIO(data),root)
        index = material.verify(root,self.rev,self.tree,self.run_id)
        print('Verified GET /user',USER,UID,'personal scopes, repository push permission, master and workflow receipt')
        return index,dict(artifact=int(ident),zip=archive,tar=content,passed=sorted(JOBS))

    def events(self):
        code,h,body = request('GET',API+PROJECT+'/events?per_page=100',None,self.auth)
        require(code==200,'events unavailable')
        now = int(parsedate_to_datetime(h['Date']).timestamp())
        events = json.loads(body)
        ids = [e['id'] for e in events]
        require(all(re.fullmatch('[0-9]+',i) for i in ids) and len(ids)==len(set(ids)), 'ambiguous event page')
        return now,events

    def event(self, pending, *, optional_tag=False):
        now,rows = self.events()
        start = pending['time']
        before = set(pending['ids'])
        if before:
            require(before.intersection(e['id'] for e in rows), 'event window lost')
        matches = []
        tag = 'v'+VERSION
        for row in rows:
            if row['id'] in before:
                continue
            payload = row['payload']
            if pending['kind']=='tag':
                if row['type'] not in ('CreateEvent','DeleteEvent') or payload.get('ref_type')!='tag' or payload.get('ref')!=tag:
                    continue
                require(row['type']=='CreateEvent', 'tag was deleted')
            else:
                if row['type']!='ReleaseEvent' or payload.get('action')!='published':
                    continue
                release = payload['release']
                if release['id']!=pending['release'] and release['tag_name']!=tag:
                    continue
                require(release['id']==pending['release'] and release['tag_name']==tag,'conflicting release event')
            stamp = datetime.fromisoformat(row['created_at'].replace('Z','+00:00')).timestamp()
            require(start<=stamp<=min(now,start+300) and row['repo']['id']==pending['repo']
                    and row['repo']['name']==REPO, 'wrong event time or project')
            require((row['actor']['login'],row['actor']['id'])==(USER,UID) and
                    row['actor'].get('type','User')=='User','unexpected event actor')
            matches.append(row['id'])
        if optional_tag and pending['kind']=='tag' and not matches:
            return None
        require(len(matches)==1,'missing or ambiguous actor event')
        print('Verified',pending['kind'],'event',matches[0],USER,UID)
        return matches[0]

    def reconcile(self, pending, state):
        """Reconcile by reads only. Never infer a missing registry response from matching bytes."""
        _,tagged,_,item,body,_,_ = state
        require(pending['revision']==self.rev and pending['run']==self.run_id and pending['repo']==self.ready(),
                'wrong pending source')
        kind = pending['kind']
        if kind=='registry':
            require(self.can_push and tagged and 'confirmed' in pending and 'accepted' in pending,
                    'unconfirmed registry write')
            ref,media,digest = pending['confirmed']
            accepted = pending['accepted']
            conditions = accepted.get('conditions')
            require(isinstance(conditions,dict) and set(conditions)<={'If-Match','If-None-Match'}
                    and accepted==self.acceptance(digest,conditions), 'registry evidence changed')
            headers = {'Content-Type':media,**conditions}
            operation = self.manifest_operation(ref,headers,digest)
            require(sha(operation)==pending['key'] and sha(self.registry.get(ref,media))==digest,
                    'registry confirmation changed')
            self.manifest_effect(pending['package'],ref,media,digest)
        elif kind=='tag':
            require(tagged and self.can_push and pending.get('outcome')=='lost',
                    'no recoverable tag response')
            self.check_tag_operation(pending)
            self.tag_proof = dict(event=self.event(pending))
        elif kind=='publish':
            require(item and not item['draft'] and item['id']==pending['release'],'publication mismatch')
            self.event(pending)
            self.published(item['id'])
        else:
            require(kind=='author' and item and item['draft'], 'unattributable previous write')
            draft = dict(tag_name=item['tag_name'],target_commitish=self.rev,name=item['name'],
                         body=body,draft=True,prerelease=False)
            operation = 'POST '+PROJECT+'/releases '+sha(encode(draft))
            require(pending['key']==sha(operation.encode()), 'unconfirmed previous write')
        self.ready()
        if kind in ('registry','tag'):
            require(self.can_push,'lost package scope')
        if kind=='registry':
            print('Verified local GHCR checkpoint and fresh GET',ref,digest,USER,UID)

    def published(self, ident):
        item = self.api(PROJECT+'/releases/tags/v'+VERSION,anonymous=True)
        require(item['id']==ident and item['tag_name']=='v'+VERSION and not item['draft']
                and not item['prerelease'] and item['target_commitish']==self.rev, 'public release mismatch')
        owner(item['author'])

    def begin(self, operation, kind, **metadata):
        require(self.journal is not None, 'read-only plan')
        require(self.read_package()==self.package_state,'package changed before write')
        repo = self.ready()
        if kind in ('registry','tag'):
            require(self.can_push, 'missing package scope')
        record = dict(key=sha(operation),kind=kind,repo=repo,revision=self.rev,run=self.run_id,
                      source=self.source,phase=self.phase,**metadata)
        self.journal.begin(record)
        print('Before write: verified GET /user',USER,UID,'repository and scope',kind,flush=True)
        return record

    def tag_request(self, mutation):
        require(VERSION=='4.0.1' and re.fullmatch('[a-f0-9]{32}',mutation),'wrong tag mutation')
        fields = dict(repositoryId=self.nodes[0],name='refs/tags/v4.0.1',oid=self.rev,
                      clientMutationId=mutation)
        return encode(dict(query=CREATE_REF,variables=dict(input=fields)))

    def check_tag_operation(self, record):
        require(record['nodes']==list(self.nodes) and record['phase']=='images' and
                record['key']==sha(self.tag_request(record['mutation'])),'different tag operation')

    def tag_payload(self, mutation):
        viewer = dict(__typename='User',login=USER,databaseId=UID,id=self.nodes[1],isViewer=True)
        repo = dict(id=self.nodes[0],nameWithOwner=REPO,owner=viewer)
        ref = dict(prefix='refs/tags/',name='v4.0.1',target=dict(__typename='Commit',oid=self.rev),
                   repository=repo)
        return dict(clientMutationId=mutation,ref=ref)

    def verify_tag_receipt(self, record):
        self.check_tag_operation(record)
        proof = record['proof']
        if record['outcome']=='lost':
            require(set(proof)=={'event'} and re.fullmatch('[0-9]+',proof['event']),'wrong tag event')
        else:
            require(record['outcome']=='received' and
                    encode(proof)==encode(self.tag_payload(record['mutation'])),'wrong mutation receipt')

    def create_tag(self):
        require(self.phase=='images' and self.targets,'tag outside image phase')
        mutation = secrets.token_hex(16)
        raw = self.tag_request(mutation)
        now,rows = self.events()
        # Only an observed transport loss with successful post-write checks
        # can enter event recovery. A crash or bad payload stays blocked.
        record = self.begin(raw,'tag',mutation=mutation,nodes=list(self.nodes),
                            time=now,ids=[r['id'] for r in rows],outcome='unverified')
        try:
            try:
                status,_,data = request('POST',API+'/graphql',raw,
                                        {**self.auth,'Content-Type':'application/json'})
            except (ConnectionError,TimeoutError,http.client.IncompleteRead):
                status = None
        finally:
            self.ready()
            require(self.can_push,'lost package scope')
        if status is None:
            self.event(record,optional_tag=True)
            self.journal.confirmed(dict(record,outcome='lost'))
            raise ValueError('lost tag mutation response')
        require(status==200,'tag mutation failed')
        result = json.loads(data)
        require('errors' not in result and encode(result['data'])==
                encode(dict(createRef=self.tag_payload(mutation))),'invalid tag mutation evidence')
        saved = self.api(PROJECT+'/git/ref/tags/v'+VERSION)
        require(saved['ref']=='refs/tags/v'+VERSION and saved['object']['type']=='commit'
                and saved['object']['sha']==self.rev,'Git reference mismatch')
        self.event(record,optional_tag=True)
        self.journal.done('tag',result['data']['createRef'])
        print('Verified createRef viewer, repository and REST commit ref',USER,UID)

    def write(self, method, path, body, actor=None):
        require((method,path,actor)==('POST',PROJECT+'/releases','author') or
                (method=='PATCH' and actor is None and re.fullmatch(PROJECT+r'/releases/[1-9][0-9]*',path)),
                'unexpected API destination')
        raw = encode(body)
        metadata = {}
        kind = actor or 'publish'
        if kind=='publish':
            now,rows = self.events()
            metadata.update(release=int(path.rsplit('/',1)[1]),time=now,ids=[r['id'] for r in rows])
        operation = method+' '+path+' '+sha(raw)
        record = self.begin(operation.encode(),kind,**metadata)
        try:
            status,h,data = request(method,API+path,raw,{**self.auth,'Content-Type':'application/json'})
        finally:
            self.ready()
        require(status==(201 if method=='POST' else 200), 'API write failed')
        result = json.loads(data)
        if actor:
            owner(result[actor])
            saved = self.api(PROJECT+'/releases/'+str(int(result['id'])))
            owner(saved['author'])
            require(all(saved[k]==v for k,v in body.items()), 'draft readback')
        else:
            self.event(record)
            require(result['id']==record['release'] and not result['draft'],'published response')
            self.published(record['release'])
        print('After write: verified GET /user',USER,UID,kind,'and independent readback')
        self.journal.done(kind)
        return result

    def manifest_operation(self, ref, headers, digest):
        media = headers['Content-Type']
        require(self.targets.get(ref)==(media,digest),'unapproved registry target or content')
        expected = {'Content-Type':media}
        if ref in MOVING and 'If-Match' in headers:
            require(re.fullmatch('"sha256:[0-9a-f]{64}"',headers['If-Match']), 'invalid channel condition')
            expected['If-Match'] = headers['If-Match']
        elif ref in FIXED+MOVING:
            expected['If-None-Match'] = '*'
        require(headers==expected,'unexpected manifest conditions')
        return encode(['PUT',REGISTRY+'manifests/'+ref,headers,digest])

    @staticmethod
    def acceptance(digest, conditions):
        # Local checkpoint after account, response and exact readback checks.
        # GHCR does not return the actor of an individual request.
        return dict(account=USER,id=UID,scope='write:packages',status=201,digest=digest,conditions=conditions)

    def registry_grant(self, push, anonymous=False):
        require(not (anonymous and push), 'anonymous write')
        access = 'pull,push' if push else 'pull'
        params = dict(service='ghcr.io',scope='repository:'+REPO+':'+access)
        auth = {}
        if not anonymous:
            params['account'] = USER
            auth['Authorization'] = 'Basic '+b64encode((USER+':'+self.token).encode()).decode()
        status,_,body = request('GET','https://ghcr.io/token?'+urlencode(params),None,auth)
        require(status==200, 'registry grant refused')
        response = json.loads(body)
        grant = response['token']
        require(isinstance(grant,str) and grant and not any(c.isspace() for c in grant)
                and response.get('access_token',grant)==grant, 'invalid registry grant')
        return grant

    def checked_push_grant(self):
        require(self.targets,'registry writes outside approved release')
        self.ready()
        require(self.can_push,'missing package scope')
        grant = self.registry_grant(True)
        print('Verified personal account',USER,UID,'write:packages, obtained GHCR grant',flush=True)
        return grant

    def registry_request(self, method, url, data, headers, anonymous=False):
        require(url.startswith(REGISTRY), 'wrong registry')
        if method in ('GET','HEAD'):
            grant = self.registry_grant(False,anonymous)
            status,h,raw = request(method,url,data,{**headers,'Authorization':'Bearer '+grant})
            if method=='GET' and status in (302,307) and '/blobs/' in url:
                return 200,{},download(h['Location'],{})
            return status,h,raw

        require(not anonymous and self.journal is not None,'read-only registry')
        uploads = REGISTRY+'blobs/uploads/'
        manifests = REGISTRY+'manifests/'
        digest = sha(data)
        if method=='POST':
            require(digest in self.blobs and url==uploads+'?'+urlencode({'digest':digest}) and
                    headers=={'Content-Type':'application/octet-stream'},'unexpected blob upload')
            operation = encode([method,url,headers,digest])
        else:
            require(method=='PUT' and url.startswith(manifests),'unexpected registry write')
            ref = url[len(manifests):]
            operation = self.manifest_operation(ref,headers,digest)

        grant = self.checked_push_grant()
        record = self.begin(operation,'registry',package=self.package_state)
        try:
            status,h,raw = request(method,url,data,{**headers,'Authorization':'Bearer '+grant})
        finally:
            self.ready()
            require(self.can_push,'lost package scope')
        require(status==201 and h.get('Docker-Content-Digest')==digest,'registry response digest')
        require(self.read_package()==self.package_state,'package changed after write')
        if method=='POST':
            code,head,_ = self.registry_request('HEAD',REGISTRY+'blobs/'+digest,None,{})
            require(code==200 and head.get('Docker-Content-Digest')==digest and
                    head.get('Content-Length')==str(len(data)),'blob confirmation')
            print('Verified GHCR POST 201 and HEAD',digest,flush=True)
        else:
            media = headers['Content-Type']
            require(self.registry.get(ref,media)==data,'registry readback')
            conditions = {k:v for k,v in headers.items() if k!='Content-Type'}
            self.journal.confirmed(dict(record,confirmed=[ref,media,digest],
                                        accepted=self.acceptance(digest,conditions)))
            self.manifest_effect(record['package'],ref,media,digest)
        self.journal.done('registry')
        return status,h,raw

    def anonymous(self):
        return Registry(REGISTRY,lambda *a:self.registry_request(*a,anonymous=True))
