"""Fixed GitHub and GHCR endpoints. No credential helpers, implicit retries or write redirects."""
from base64 import b64encode
import io
import json
import os
import stat
from datetime import datetime
from email.utils import parsedate_to_datetime
import re
from urllib.parse import parse_qs, urlencode, urlsplit, urljoin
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
UPLOAD = 'https://uploads.github.com'+PROJECT+'/releases/'
REGISTRY = 'https://ghcr.io/v2/'+REPO+'/'
WORKFLOW = '.github/workflows/ci.yml'
# This approval is deliberately narrower than the general stable-version policy.
FIXED = ('v4.0.0','4.0.0')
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
        self.repo_id = None
        self.run_path = PROJECT+f'/actions/runs/{run}'
        self.registry = Registry(REGISTRY,self.registry_request)
        self.upload = None
        self.targets = {}
        self.blobs = set()

    def bind_release(self, root, index, phase, image, version):
        """Limit the account-based GHCR evidence to the verified S44 graph."""
        publication(version)
        require(version==VERSION=='4.0.0' and tags(version)==(FIXED,MOVING)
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
        owner(json.loads(body))
        scopes = {s.strip() for s in h.get('X-OAuth-Scopes','').split(',')}
        require(scopes.intersection({'read:packages','write:packages'}) and scopes.intersection({'public_repo','repo'}), 'missing personal scopes')
        self.can_push = 'write:packages' in scopes

    def ready(self):
        repo = self.api(PROJECT)
        owner(repo['owner'])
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

    def verify_package(self, prior, manifest):
        state = self.read_package()
        require(state and (prior is None or prior==state)
                and self.package_state in (None,state), 'package missing or changed')
        if self.journal and prior is None:
            self.journal.remember_package(state,manifest)
        print('Verified GET',PACKAGE,'new' if prior is None else 'existing',state,
              'owner',USER,UID,'type container')
        self.package_state = state

    def manifest_effect(self, prior, ref, media, digest):
        self.verify_package(prior,digest)
        require(self.package_state['repository'] and self.package_state['visibility']=='public',
                'public linked package required')
        if ref in MOVING:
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

    def event(self, pending):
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
            require((row['actor']['login'],row['actor']['id'])==(USER,UID),'unexpected event actor')
            matches.append(row['id'])
        require(len(matches)==1,'missing or ambiguous actor event')
        print('Verified',pending['kind'],'event',matches[0],USER,UID)

    def reconcile(self, pending, state):
        """Reconcile by reads only. Never infer a missing registry response from matching bytes."""
        index,tagged,_,item,assets,missing,body,_,_ = state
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
            if pending['package'] is None:
                require(media==oci.MANIFEST and ref==json.loads(index)['manifests'][0]['digest'],
                        'wrong first manifest confirmation')
                self.verify_package(None,digest)
            else:
                self.manifest_effect(pending['package'],ref,media,digest)
        elif kind=='tag':
            require(tagged,'missing ref')
            self.event(pending)
        elif kind=='publish':
            require(item and not item['draft'] and not missing and item['id']==pending['release'],'publication mismatch')
            self.event(pending)
            self.published(item['id'])
        else:
            require(kind in ('author','uploader') and item and item['draft'], 'unattributable previous write')
            draft = dict(tag_name=item['tag_name'],target_commitish=self.rev,name=item['name'],
                         body=body,draft=True,prerelease=False)
            known = ['POST '+PROJECT+'/releases '+sha(encode(draft))]
            for name in assets.keys()-set(missing):
                known.append('POST '+UPLOAD+str(int(item['id']))+'/assets?name='+name+' '+sha(assets[name]))
            require(pending['key'] in {sha(op.encode()) for op in known}, 'unconfirmed previous write')
        self.ready()
        if kind=='registry':
            require(self.can_push,'lost package scope')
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

    def write(self, method, path, body, actor=None):
        asset = path.startswith(UPLOAD)
        require(asset or path.startswith(PROJECT+'/'), 'unexpected API destination')
        raw = body if asset else encode(body)
        metadata = {}
        kind = actor
        if not actor:
            kind = 'tag' if method=='POST' else 'publish'
            if kind=='publish':
                metadata['release'] = int(path.rsplit('/',1)[1])
            now,rows = self.events()
            metadata.update(time=now, ids=[r['id'] for r in rows])
        operation = method+' '+path+' '+sha(raw)
        record = self.begin(operation.encode(),kind,**metadata)
        status,h,data = request(method,path if asset else API+path,raw,
                                {**self.auth,'Content-Type':'application/octet-stream' if asset else 'application/json'})
        require(status==(201 if method=='POST' else 200), 'API write failed')
        self.ready()
        result = json.loads(data)
        if actor:
            owner(result[actor])
            if asset:
                require(result['state']=='uploaded' and result['digest']==sha(raw) and
                        result['name']==path.split('?name=')[1], 'uploaded asset response')
                link = API+PROJECT+'/releases/assets/'+str(int(result['id']))
                require(download(link,{**self.auth,'Accept':'application/octet-stream'})==raw,'asset readback')
            else:
                saved = self.api(PROJECT+'/releases/'+str(int(result['id'])))
                owner(saved['author'])
                require(all(saved[k]==v for k,v in body.items()), 'draft readback')
        else:
            self.event(record)
            if kind=='tag':
                require(result['ref']==body['ref'] and result['object']['sha']==self.rev,'ref creation response')
                saved = self.api(PROJECT+'/git/ref/tags/v'+VERSION)
                require(saved['ref']==body['ref'] and saved['object']['type']=='commit'
                        and saved['object']['sha']==self.rev, 'Git reference mismatch')
            else:
                require(result['id']==record['release'] and not result['draft'],'published response')
                self.published(record['release'])
        print('After write: verified GET /user',USER,UID,kind,'and independent readback')
        self.journal.done()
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
        if method=='GET':
            grant = self.registry_grant(False,anonymous)
            status,h,raw = request(method,url,data,{**headers,'Authorization':'Bearer '+grant})
            if status in (302,307) and '/blobs/' in url:
                return 200,{},download(h['Location'],{})
            return status,h,raw

        require(not anonymous and self.journal is not None,'read-only registry')
        uploads = REGISTRY+'blobs/uploads/'
        manifests = REGISTRY+'manifests/'
        digest = sha(data)
        if method=='POST':
            require(self.blobs and url==uploads and data==b'' and not headers and self.upload is None,
                    'unexpected upload request')
            operation = encode([method,url,headers,digest])
        elif method=='PUT' and url.startswith(manifests):
            ref = url[len(manifests):]
            operation = self.manifest_operation(ref,headers,digest)
        else:
            require(method=='PUT' and self.upload and digest in self.blobs
                    and headers=={'Content-Type':'application/octet-stream'}
                    and url==self.upload+('&' if '?' in self.upload else '?')+urlencode({'digest':digest}),
                    'unexpected blob or upload session')
            self.upload = None
            operation = encode([method,uploads,headers,digest])

        grant = self.checked_push_grant()
        record = self.begin(operation,'registry',package=self.package_state)
        try:
            status,h,raw = request(method,url,data,{**headers,'Authorization':'Bearer '+grant})
        finally:
            self.ready()
            require(self.can_push,'lost package scope')
        require(status==(202 if method=='POST' else 201), 'registry write failed')
        if method=='POST':
            location = urljoin(url,h['Location'])
            require(location.startswith(uploads) and '#' not in location and
                    'digest' not in parse_qs(urlsplit(location).query,keep_blank_values=True) and
                    re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9._~-]*',location[len(uploads):].split('?')[0]),
                    'upload location')
            code,_,_ = request('GET',location,None,{'Authorization':'Bearer '+self.registry_grant(True)})
            require(code==204, 'cannot verify upload session')
            self.upload = location
            print('After write: verified GET /user',USER,UID,'write:packages, GHCR POST 202, session GET 204',flush=True)
        else:
            require(h['Docker-Content-Digest']==digest, 'registry response digest')
            media = headers['Content-Type']
            manifest = url.startswith(manifests)
            require(self.registry.get(ref if manifest else digest,media)==data,'registry readback')
            print('After write: verified GET /user',USER,UID,'write:packages, GHCR PUT 201, GET',digest,flush=True)
            if manifest:
                conditions = {k:v for k,v in headers.items() if k!='Content-Type'}
                self.journal.confirmed(dict(record,confirmed=[ref,media,digest],
                                            accepted=self.acceptance(digest,conditions)))
                self.manifest_effect(record['package'],ref,media,digest)
        self.journal.done()
        return status,h,raw

    def anonymous(self):
        return Registry(REGISTRY,lambda *a:self.registry_request(*a,anonymous=True))
