"""Run from a clean, reviewed master checkout. See docs/release.md."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
import oci
from policy import require, stable, tags, VERSION, IMAGE, SOURCE
from service import Service, API, PROJECT, PACKAGE, UPLOAD, credential, owner, download
from transport import objects

TAG = 'v'+VERSION
REF = PROJECT+'/git/ref/tags/'+TAG
PACKAGE_PAGE = SOURCE+'/pkgs/container/step-ui'
RELEASES = PROJECT+'/releases'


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
    def __init__(self, path, resume, service, state):
        require(path.resolve()==path and path.is_dir() and path.stat().st_uid==os.getuid()
                and not path.stat().st_mode & 0o077, 'private journal directory required')
        self.fd = os.open(path,os.O_DIRECTORY)
        fcntl.flock(self.fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.package_file = path/(TAG+'.package')
        self.pending = path/(TAG+'.pending')
        if self.package_file.exists():
            require(not self.package_file.is_symlink() and service.package_state and
                    self.package_file.read_text()==str(service.package_state['id']), 'package ID changed')
        if self.pending.exists():
            require(resume, 'pending write, audit before resume')
            require(not self.pending.is_symlink(),'linked journal')
            service.reconcile(json.loads(self.pending.read_bytes()),state)
            self.done()
            print('Pending write verified by readback. Review a new plan before continuing.')
            self.reconciled = True
        else:
            self.reconciled = False
        self.remember_package(service.package_state)

    def remember_package(self, state):
        if state and not self.package_file.exists():
            with self.package_file.open('x') as out:
                out.write(str(state['id']))
                out.flush()
                os.fsync(out.fileno())
            os.fsync(self.fd)

    def confirmed(self, record):
        # The response, identity and byte-for-byte readback succeeded. Only package metadata may lag.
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


def channels(registry, index):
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
        if old!=index:
            changes[tag] = old
    return changes


def release_text(notes, target, assets):
    lines = [notes.strip(),'',f'[Container package]({PACKAGE_PAGE}) · `{IMAGE}:{TAG}` · `{IMAGE}:{VERSION}`',
             '',f'`STEP_UI_IMAGE={IMAGE}@{target}`','',
             f'[Install]({SOURCE}/blob/{TAG}/docs/online.md) · [Migration]({SOURCE}/blob/{TAG}/docs/migration.md) · '
             f'[Compare]({SOURCE}/compare/v3.3.0...{TAG})','',
             'Verify SHA256SUMS before extracting. SHA-256 `'+oci.sha(assets['SHA256SUMS'])[7:]+'`','']
    lines.extend(f'- [{name}]({SOURCE}/releases/download/{TAG}/{name})' for name in sorted(assets))
    return '\n'.join(lines)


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
    require(item['name']=='Step UI '+VERSION and not item['prerelease'] and item['target_commitish']==service.rev
            and item['body']==body and (not public or not item['draft']), 'different release')
    seen = set()
    for asset in service.api(RELEASES+f"/{int(item['id'])}/assets?per_page=100",anonymous=public):
        owner(asset['uploader'])
        name = asset['name']
        require(name in assets and name not in seen and asset['state']=='uploaded'
                and asset['digest']==oci.sha(assets[name]), 'conflicting release asset')
        link = SOURCE+'/releases/download/'+TAG+'/'+name
        require(asset['browser_download_url']==link, 'unexpected asset link')
        url = API+RELEASES+'/assets/'+str(int(asset['id']))
        data = download(link,{}) if public else download(url,{**service.auth,'Accept':'application/octet-stream'})
        require(data==assets[name],'asset readback')
        seen.add(name)
    return item,sorted(assets.keys()-seen)


def public_image(service, index):
    package(service,True)
    registry = service.anonymous()
    for tag in (*tags(VERSION)[0],oci.sha(index)):
        require(registry.get(tag,oci.INDEX)==index, 'anonymous tag or digest mismatch')
    oci.validate(index,registry.get,VERSION,service.rev,service.tree,service.run_id)
    for url in (PACKAGE_PAGE, SOURCE+'/compare/v3.3.0...'+TAG,
                *(SOURCE+'/blob/'+TAG+'/docs/'+f for f in ('online.md','migration.md'))):
        require(download(url,{}), 'missing public link')


def prepare(service, root, phase, notes):
    index,proof = service.acquire(root)
    target = oci.sha(index)
    if phase=='export':
        return dict(phase=phase,source=service.rev,tree=service.tree,run=service.run_id,
                    version=VERSION,index=target,proof=proof,actions=['export verified files'],blockers=[]),None
    registry = service.registry
    tagged = check_tag(service)
    visibility = package(service,phase!='images')
    assets = {p.name:p.read_bytes() for p in (root/'assets').iterdir()}
    body = release_text(notes,target,assets)
    item,missing = existing(service,body,assets)
    fixed = []
    for tag in tags(VERSION)[0]:
        current = registry.get(tag,oci.INDEX,True)
        require(current is None or current==index,'immutable version conflict')
        if current is None:
            fixed.append(tag)
    actions = []
    moves = {}
    if phase=='images':
        require(not item or (tagged and not fixed), 'inconsistent release')
        for ref,kind,data in objects(root/'oci',index):
            actual = registry.get(ref,kind,True)
            if actual is None:
                require(not item and len(fixed)==2, 'missing published object')
                actions.append(ref)
            else:
                require(actual==data,'different remote object')
        if not tagged:
            actions.insert(0,'create '+TAG)
        actions.extend('create image '+tag for tag in fixed)
    else:
        require(tagged and not fixed and notes.strip(), 'finish images and supply approved notes')
        public_image(service,index)
        if phase=='draft':
            require(not item or item['draft'] or not missing,'incomplete public release')
            if not item:
                actions.append('create draft')
            actions.extend('upload '+name for name in missing)
        else:
            require(item and not missing, 'missing release assets')
            if phase=='publish' and item['draft']:
                actions.append('publish '+TAG)
            else:
                require(not item['draft'], 'stable release not public')
                public,absent = existing(service,body,assets,True)
                require(public and not absent, 'anonymous release verification')
                if phase=='channels':
                    moves = channels(registry,index)
                    actions.extend('advance '+tag for tag in moves)
    plan = dict(phase=phase,source=service.rev,tree=service.tree,run=service.run_id,version=VERSION,
                image=IMAGE,index=target,package=visibility,proof=proof,body=oci.sha(body.encode()),
                release=item['id'] if item else None,actions=actions,blockers=[] if service.can_push or phase not in ("images","channels") else ["write:packages required"],
                previous={tag:oci.sha(old) if old else None for tag,old in moves.items()})
    return plan,(index,tagged,fixed,item,assets,missing,body,moves,actions)


def execute(service, root, phase, state):
    index,tagged,fixed,item,assets,missing,body,moves,actions = state
    registry = service.registry
    if phase=='images':
        if not tagged:
            require(not check_tag(service),'Git tag appeared')
            service.write('POST',PROJECT+'/git/refs',dict(ref='refs/tags/'+TAG,sha=service.rev))
        require(check_tag(service),'tag readback')
        for ref,kind,data in objects(root/'oci',index):
            require(oci.sha(data)==ref, 'source changed')
            if registry.get(ref,kind,True) is None:
                require(ref in actions,'remote object disappeared')
                registry.put(ref,kind,data)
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
        for name in missing:
            item,absent = existing(service,body,assets)
            require(item and item['id']==release_id and item['draft'] and name in absent and check_tag(service),'draft changed')
            service.write('POST',UPLOAD+str(int(item['id']))+'/assets?name='+name,assets[name],'uploader')
        item,absent = existing(service,body,assets)
        require(item and item['id']==release_id and not absent, 'incomplete draft')
        return
    if phase=='publish' and item['draft']:
        require(check_tag(service) and existing(service,body,assets)==(item,[]),'draft changed')
        service.write('PATCH',RELEASES+'/'+str(int(item['id'])),dict(draft=False,prerelease=False))
    public,absent = existing(service,body,assets,True)
    require(public and not absent and public['id']==item['id'],'public release readback')
    for tag,old in moves.items():
        require(check_tag(service) and channels(registry,index)[tag]==old, 'channel moved')
        registry.put(tag,oci.INDEX,index,old)
        require(service.anonymous().get(tag,oci.INDEX)==index,'anonymous channel verification')


def main():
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
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)/'verified'
        plan,state = prepare(service,root,args.phase,notes)
        approval = oci.sha(oci.encode(plan))
        print(json.dumps(plan,indent=2),approval,flush=True)
        if args.mode=='plan':
            return
        require(not plan['blockers'] and args.approve==approval and sys.stdin.isatty(),'blocked or unapproved plan')
        require(input('Execute this reviewed plan? [yes/no] ')=='yes','cancelled')
        if args.phase=='export':
            require(args.output and args.output.resolve()==args.output, 'new absolute destination required')
            args.output.mkdir(mode=0o700)
            shutil.copytree(root,args.output/'material')
            (args.output/'verification.json').write_bytes(oci.encode(plan))
            return
        require(args.state,'private journal required')
        service.journal = Journal(args.state,args.mode=='resume',service,state)
        if plan['actions'] and not service.journal.reconciled:
            execute(service,root,args.phase,state)
            print('Verified phase',args.phase,plan['index'])


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as error:
        # Remote errors, headers, signed URLs and local paths never go to logs.
        print('Stopped. Verify identity, source, permissions and remote state before resuming.',
              getattr(error,'operator_message',type(error).__name__),file=sys.stderr)
        sys.exit(1)
