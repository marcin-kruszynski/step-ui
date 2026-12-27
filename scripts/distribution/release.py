"""Run from a clean, reviewed master checkout. See docs/release.md."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
from contextlib import nullcontext
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
import oci
from policy import require, stable, tags, VERSION, PREVIOUS, publication, IMAGE, SOURCE
from service import Service, PROJECT, PACKAGE, credential, owner, download
from transport import objects

LOCAL_IMAGE = 'localhost/step-ui:'+VERSION
TAG = 'v'+VERSION
REF = PROJECT+'/git/ref/tags/'+TAG
PACKAGE_PAGE = SOURCE+'/pkgs/container/step-ui'
RELEASES = PROJECT+'/releases'
RECORD_ID = 'record first package ID locally, keep pending'


def checkout():
    require(Path.cwd()==Path(__file__).resolve().parents[2], 'repository root required')
    def git(*args):
        return subprocess.check_output(['git',*args],text=True,stderr=subprocess.DEVNULL,
                                       env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent',
                                            'GIT_CONFIG_NOSYSTEM':'1','GIT_OPTIONAL_LOCKS':'0'}).strip()
    require(not git('status','--porcelain','--untracked-files=all') and git('branch','--show-current')=='master',
            'clean master required')
    return git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}')


class Journal:
    """One private directory per release. A lost response must be reconciled, never replayed."""
    def __init__(self, path, planning):
        require(path and path.resolve()==path and path.is_dir() and path.stat().st_uid==os.getuid()
                and not path.stat().st_mode & 0o077, 'private journal directory required')
        self.package_file = path/(TAG+'.package')
        self.pending = path/(TAG+'.pending')
        self.planning = planning
        self.path = path

    def __enter__(self):
        self.fd = os.open(self.path,os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            lock = fcntl.LOCK_SH if self.planning else fcntl.LOCK_EX
            fcntl.flock(self.fd,lock | fcntl.LOCK_NB)
            return self
        except BaseException:
            os.close(self.fd)
            raise

    def __exit__(self,*args):
        os.close(self.fd)

    def read(self, path):
        require(not path.is_symlink(),'linked journal')
        if not path.exists():
            return None
        require(path.is_file() and path.stat().st_nlink==1 and path.stat().st_uid==os.getuid(),
                'unsafe journal')
        value = json.loads(path.read_bytes())
        require(isinstance(value,dict) and value.get('source')==self.source, 'journal source changed')
        return value

    def snapshot(self, service):
        self.source = service.source
        self.saved = self.read(self.package_file)
        self.record = self.read(self.pending)
        require(not self.pending.with_suffix('.confirmed').exists(),'interrupted journal update')
        if self.saved is not None:
            origin,manifest = self.saved['origin'],self.saved['manifest']
            require(set(self.saved)=={'origin','source','manifest','id'} and
                    ((origin=='existing' and manifest is None) or
                     (origin=='absent before first manifest' and re.fullmatch('sha256:[0-9a-f]{64}',manifest)))
                    and type(self.saved['id']) is int and self.saved['id']>0, 'unknown package origin')
        pending = None
        if self.record is not None:
            r = self.record
            require(r['phase']==service.phase and r['repo']==service.repo_id and r['revision']==service.rev
                    and r['run']==service.run_id and r['kind'] in ('tag','registry','author','uploader','publish')
                    and re.fullmatch('sha256:[0-9a-f]{64}',r['key']), 'wrong pending operation')
            pending = dict(kind=r['kind'],key=r['key'],confirmed='confirmed' in r)
        return dict(digest=oci.sha(oci.encode([self.saved,self.record])),pending=pending,
                    package=self.saved)

    def remember_package(self, state, manifest=None):
        if not state:
            return
        if self.saved is not None:
            require(self.saved['id']==state['id'],'package ID changed')
            return
        self.saved = dict(source=self.source,id=state['id'],manifest=manifest,
                          origin='absent before first manifest' if manifest else 'existing')
        with self.package_file.open('x') as out:
            json.dump(self.saved,out)
            out.flush()
            os.fsync(out.fileno())
        os.fsync(self.fd)

    def confirmed(self, record):
        # Account, acceptance and bytes are verified. Metadata or anonymous reads may lag.
        tmp = self.pending.with_suffix('.confirmed')
        with tmp.open('x') as out:
            json.dump(record,out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp,self.pending)
        os.fsync(self.fd)

    def begin(self, record):
        with self.pending.open('x') as out:
            json.dump(record,out)
            out.flush()
            os.fsync(out.fileno())
        os.fsync(self.fd)
        print('Pending',record['kind'],record['key'],flush=True)

    def done(self):
        self.pending.unlink()
        os.fsync(self.fd)


def check_tag(service):
    tag = service.api(REF,optional=True)
    if tag is None:
        return False
    require(tag['ref']=='refs/tags/'+TAG and tag['object']['type']=='commit'
            and tag['object']['sha']==service.rev,'Git tag conflict')
    return True


def package(service, public):
    state = service.read_package()
    if public:
        require(state and state['repository'] and state['visibility']=='public',
                'confirm public package and repository link manually')
    service.package_state = state
    return state


def channels(registry, index, anonymous):
    changes = {}
    for tag in tags(VERSION)[1]:
        old = registry.get(tag,oci.INDEX,True)
        if old is not None and old!=index:
            old_version = json.loads(old)['annotations']['org.opencontainers.image.version']
            prior = stable(old_version)
            require(prior<stable(VERSION) and (tag=='latest' or old_version.startswith(tag+'.')),
                    'channel downgrade or conflict')
            oci.validate(old,registry.get,old_version)
            for fixed in tags(old_version)[0]:
                require(registry.get(fixed,oci.INDEX)==old, 'unanchored channel')
        if old==index:
            require(anonymous.get(tag,oci.INDEX)==index, 'anonymous channel verification')
            print('Verified anonymous channel',tag,oci.sha(index))
        else:
            changes[tag] = old
    return changes


def standalone(image):
    template = (Path(__file__).resolve().parents[2]/'compose.yml').read_text()
    require(template.count(LOCAL_IMAGE)==1, 'one application version required')
    return template.replace(LOCAL_IMAGE,image)


def trial(number):
    """Render a local rehearsal without a service, account, tag or upload."""
    require(number in ('1','2'), 'unknown trial')
    image = 'localhost/step-ui:'+(PREVIOUS if number=='1' else VERSION)
    compose = standalone(image)
    body = ('Local development only. Save as `compose.yml` in an empty directory. '
            'Run `docker compose up -d` for Step UI and Step CA. '
            'Create the first account with `docker compose exec step-ui ./main admin create`. '
            'Open http://localhost:3000. Change only the UI version for updates.\n\n'
            '```yaml\n'+compose+'```\n')
    return dict(image=image,body=body,assets=[])


def release_text(notes):
    publication(VERSION)
    compose = standalone(f'{IMAGE}:{VERSION}')
    require(all(word not in notes+compose for word in ('compose.trial','localhost/step-ui','0.0.0-trial')),
            'trial reference in release')
    return (notes.strip()+'\n\n'+f'[Container package]({PACKAGE_PAGE})\n\n'
            '**Upgrading from 3.3.0**\n\nStop the original project and verify a full backup. '
            f'Follow the [migration guide]({SOURCE}/blob/{TAG}/docs/online.md#existing-installations) '
            'for your existing CA and transport. After automatic migration check the original account, '
            'CA fingerprint and inventory before resuming work.\n\n'
            '**Later updates**\n\nBack up the stopped project, keep its name, volumes, data and CA settings. '
            'Change only the Step UI version in `x-ui` and run `docker compose up -d`.\n\n'
            '**New installation**\n\nFor a new installation save this as `compose.yml` in an empty directory. '
            'Run `docker compose up -d` for Step UI and Step CA. '
            'Create the first account with `docker compose exec step-ui ./main admin create`. '
            'Open http://localhost:3000. Change only the UI version for updates.\n\n'
            '```yaml\n'+compose+'```\n')


def existing(service, body, assets, public=False):
    found = service.api(RELEASES+'?per_page=100',anonymous=public)
    matches = [r for r in found if r['tag_name']==TAG]
    for item in found:
        if not item['draft'] and not item['prerelease'] and re.fullmatch(r'v?\d+\.\d+\.\d+',item['tag_name']):
            require(stable(item['tag_name'].removeprefix('v'))<=stable(VERSION),'newer stable release exists')
    if not matches:
        return None,sorted(assets)
    item, = matches
    owner(item['author'])
    require(type(item['id']) is int and item['id']>0 and item['name']=='Step UI '+VERSION
            and not item['prerelease'] and item['target_commitish']==service.rev
            and item['body']==body and (not public or not item['draft']), 'different release')
    require(not assets and item.get('assets',[])==[] and
            service.api(RELEASES+f"/{int(item['id'])}/assets?per_page=100",anonymous=public)==[],
            'unexpected release attachments')
    stable_item = {k:item[k] for k in ('id','tag_name','name','target_commitish','body','draft','prerelease')}
    return dict(stable_item,asset_ids={}),[]


def public_image(service, index):
    require(service.read_package()==service.package_state,'package changed')
    registry = service.anonymous()
    for tag in (*tags(VERSION)[0],oci.sha(index)):
        require(registry.get(tag,oci.INDEX)==index, 'anonymous tag or digest mismatch')
    oci.validate(index,registry.get,VERSION,service.rev,service.tree,service.run_id)
    for url in (PACKAGE_PAGE, SOURCE+'/compare/v3.3.0...'+TAG,
                SOURCE+'/blob/'+TAG+'/docs/online.md'):
        require(download(url,{}), 'missing public link')


def prepare(service, root, phase, notes, journal):
    index,proof = service.acquire(root)
    target = oci.sha(index)
    if phase=='export':
        return dict(phase=phase,source=service.rev,tree=service.tree,run=service.run_id,
                    version=VERSION,index=target,proof=proof,actions=['export verified files'],blockers=[]),None
    service.source = oci.sha(oci.encode([service.repo_id,service.rev,service.tree,service.run_id,VERSION,target,proof]))
    service.bind_release(root,index,phase,IMAGE,VERSION)
    snapshot = journal.snapshot(service)
    pending = journal.record
    blockers = []
    if phase in ('images','channels') and not service.can_push:
        blockers.append('write:packages required')
    if pending and pending['kind']=='registry' and not {'confirmed','accepted'}<=pending.keys():
        blockers.append('lost registry response or incomplete account and content checks, do not replay')
    registry = service.registry
    tagged = check_tag(service)
    visibility = package(service,phase!='images')
    if journal.saved and (not visibility or journal.saved['id']!=visibility['id']):
        blockers.append('recorded package ID missing or changed')
    unpublished = visibility and (not visibility['repository'] or visibility['visibility']!='public')
    record_id = (unpublished and journal.saved is None and phase=='images' and pending
                 and pending['kind']=='registry' and pending['package'] is None)
    if unpublished and not record_id:
        blockers.append('public package linked to the source repository required')
    assets = {}  # Checksums, SBOMs and rehearsal inputs stay private.
    body = release_text(notes)
    item,missing = existing(service,body,assets)
    fixed = []
    for tag in tags(VERSION)[0]:
        current = registry.get(tag,oci.INDEX,True)
        require(current is None or current==index,'immutable version conflict')
        if current is None:
            fixed.append(tag)
    actions = []
    moves = {}
    first_manifest = None
    if phase=='images':
        require(not item or (tagged and not fixed), 'inconsistent release')
        found_manifest = len(fixed)!=2
        for ref,kind,data in objects(root/'oci',index):
            actual = registry.get(ref,kind,True)
            if actual is None:
                require(not item and len(fixed)==2, 'missing published object')
                if not first_manifest:
                    actions.append(ref)
                    if not visibility and kind==oci.MANIFEST:
                        first_manifest = ref
            else:
                require(actual==data,'different remote object')
                found_manifest |= kind in (oci.MANIFEST,oci.INDEX)
        if found_manifest and not visibility:
            blockers.append('registry manifest without package metadata')
        if not tagged:
            actions.insert(0,'create '+TAG)
        if not first_manifest:
            actions.extend('create image '+tag for tag in fixed)
    else:
        require(tagged and not fixed and notes.strip(), 'finish images and supply approved notes')
        public_image(service,index)
        if phase=='draft':
            require(not item or item['draft'] or not missing,'incomplete public release')
            if not item:
                actions.append('create draft')

        else:
            require(item and not missing, 'missing release')
            if phase=='publish' and item['draft']:
                actions.append('publish '+TAG)
            else:
                require(not item['draft'], 'stable release not public')
                public,absent = existing(service,body,assets,True)
                require(public==item and not absent, 'anonymous release verification')
                if phase=='channels':
                    moves = channels(registry,index,service.anonymous())
                    actions.extend('advance '+tag for tag in moves)
    state = (index,tagged,fixed,item,assets,missing,body,moves,actions)
    mode = 'write' if actions else 'complete'
    if pending:
        mode = 'reconcile by reads only'
        actions = []
        if not blockers:
            try:
                service.reconcile(pending,state)
                if record_id:
                    mode = RECORD_ID
                    actions = [f"Record package ID {visibility['id']} locally and retain pending manifest"]
            except ValueError as error:
                blockers.append(getattr(error,'operator_message','pending operation not verified'))
    elif phase=='images' and not tagged and not blockers:
        # Both planning and locked execution must check the registry before
        # creating a Git ref. Discard this grant. Each write gets a fresh one.
        try:
            service.checked_push_grant()
        except ValueError:
            blockers.append('personal account or registry grant not verified before Git tag')
    plan = dict(phase=phase,source=service.rev,tree=service.tree,run=service.run_id,version=VERSION,
                image=IMAGE,index=target,package=visibility,proof=proof,body=oci.sha(body.encode()),
                registry_evidence='Personal account, GHCR response and readback. No independent per-request actor.',
                release=item['id'] if item else None,assets=item['asset_ids'] if item else {},
                mode='blocked' if blockers else mode,journal=snapshot,actions=actions,blockers=blockers,
                stop_after_manifest=None if pending else first_manifest,
                previous={tag:oci.sha(old) if old else None for tag,old in moves.items()})
    return plan,state


def execute(service, root, phase, state):
    index,tagged,fixed,item,assets,missing,body,moves,actions = state
    registry = service.registry
    if phase=='images':
        if not tagged:
            require(not check_tag(service),'Git tag appeared')
            service.write('POST',PROJECT+'/git/refs',dict(ref='refs/tags/'+TAG,sha=service.rev))
        require(check_tag(service),'tag readback')
        for ref,kind,data in objects(root/'oci',index):
            require(oci.sha(data)==ref and (ref in service.blobs or ref in service.targets), 'source changed')
            if registry.get(ref,kind,True) is None:
                require(ref in actions,'remote object disappeared')
                first = service.package_state is None and kind==oci.MANIFEST
                registry.put(ref,kind,data)
                if first:
                    print('First package verified. Review a new images plan with the recorded package ID.')
                    return
            require(registry.get(ref,kind)==data,'transfer readback')
        for tag in fixed:
            require(check_tag(service),'tag changed')
            registry.put(tag,oci.INDEX,index)
        for tag in tags(VERSION)[0]:
            require(registry.get(tag,oci.INDEX)==index,'tag readback')
        print('Check package linkage and visibility separately.',PACKAGE_PAGE)
        return
    if phase=='draft':
        if not item:
            require(check_tag(service) and not existing(service,body,assets)[0], 'release changed')
            item = service.write('POST',RELEASES,dict(tag_name=TAG,target_commitish=service.rev,
                          name='Step UI '+VERSION,body=body,draft=True,prerelease=False),'author')
        release_id = item['id']
        item,absent = existing(service,body,assets)
        require(item and item['id']==release_id and not absent, 'incomplete draft')
        return
    if phase=='publish' and item['draft']:
        require(check_tag(service) and existing(service,body,assets)==(item,[]),'draft changed')
        service.write('PATCH',RELEASES+'/'+str(int(item['id'])),dict(draft=False,prerelease=False))
    public,absent = existing(service,body,assets,True)
    require(public==dict(item,draft=False) and not absent,'public release readback')
    for tag,old in moves.items():
        require(check_tag(service) and channels(registry,index,service.anonymous())[tag]==old, 'channel moved')
        registry.put(tag,oci.INDEX,index,old)
    if phase=='channels':
        require(not channels(registry,index,service.anonymous()),'incomplete channels')


def main():
    publication(VERSION)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=('plan','execute','resume'))
    parser.add_argument('phase',choices=('export','images','draft','publish','channels'))
    parser.add_argument('--run',type=int,required=True)
    parser.add_argument('--attempt',type=int,required=True)
    parser.add_argument('--notes',type=Path,required=True)
    parser.add_argument('--credential-fd',type=int,required=True)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--approve')
    parser.add_argument('--state',type=Path)
    args = parser.parse_args()
    require(args.run>0 and args.attempt>0 and not any(os.getenv(k) for k in ('CI','GITHUB_ACTIONS','GITHUB_TOKEN','SSLKEYLOGFILE')),
            'interactive operator only')
    require(args.credential_fd>2, 'separate credential descriptor required')
    os.set_inheritable(args.credential_fd,False)
    rev,tree = checkout()
    notes = args.notes.read_text()
    require(notes.strip() and 'ghp_' not in notes, 'check release notes')
    token = credential(args.credential_fd)
    service = Service(token,rev,tree,args.run,args.attempt)
    planning = args.mode=='plan'
    lock = nullcontext() if args.phase=='export' else Journal(args.state,planning)
    with lock as journal, tempfile.TemporaryDirectory() as work:
        if not planning:
            require(args.approve and re.fullmatch('sha256:[0-9a-f]{64}',args.approve)
                    and sys.stdin.isatty(),'reviewed plan and terminal required')
            require(input(f'Apply only the reviewed {args.phase} plan {args.approve}? [yes/no] ')=='yes','cancelled')
        root = Path(work)/'verified'
        plan,state = prepare(service,root,args.phase,notes,journal)
        approval = oci.sha(oci.encode(plan))
        print(json.dumps(plan,indent=2),approval,flush=True)
        if planning:
            return
        require(not plan['blockers'] and args.approve==approval,'blocked or unapproved plan')
        if args.phase=='export':
            require(args.output and args.output.resolve()==args.output, 'new absolute destination required')
            args.output.mkdir(mode=0o700)
            shutil.copytree(root,args.output/'material')
            (args.output/'verification.json').write_bytes(oci.encode(plan))
            return
        require(journal.snapshot(service)==plan['journal'],'journal changed during verification')
        service.journal = journal
        if journal.record:
            require(args.mode=='resume','pending write, resume by reads only')
            pending = journal.record
            if pending['kind']=='registry' and pending['package'] is None:
                observed = service.package_state
                require(observed and service.read_package()==observed==plan['package'],'package changed before recording')
                journal.remember_package(observed,pending['confirmed'][2])
                if plan['mode']==RECORD_ID:
                    print('Recorded first package ID',observed['id'],'locally. Pending manifest retained.')
                    return
                require(observed['repository'] and observed['visibility']=='public','public linked package required')
            journal.done()
            print('Pending write verified by readback. Review a new plan before continuing.')
        elif plan['actions']:
            journal.remember_package(service.package_state)
            execute(service,root,args.phase,state)


if __name__=='__main__':
    try:
        if len(sys.argv)==3 and sys.argv[1]=='trial':
            print(json.dumps(trial(sys.argv[2])))
        else:
            main()
    except (Exception,KeyboardInterrupt) as error:
        # Remote errors, headers, signed URLs and local paths never go to logs.
        print('Stopped. Verify identity, source, permissions and remote state before resuming.',
              getattr(error,'operator_message',type(error).__name__),file=sys.stderr)
        sys.exit(1)
