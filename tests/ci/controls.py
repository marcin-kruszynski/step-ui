"""Destructive controls use only disposable sentinels in this run."""
import os
import secrets
import signal
import shutil
import subprocess
import tempfile
import sys
import time
from pathlib import Path
from guard import occupied, require
from resources import build, cleanup, docker, image_id, journal, owner, reserve, vacant


def preflight(name):
    require(not occupied(name), 'project collision')
    for suffix in ('ca-state', 'ca-client', 'ca-ui-data', 'ca-root-key'):
        require(not docker('volume','ls','-q','--filter','name=^'+name+'_'+suffix+'$'), 'volume collision')


def verify(volume):
    require(docker('volume','inspect','-f','{{index .Labels "s37.owner"}}',volume).decode()
            == os.environ['owner'], 'volume owner mismatch')


def interrupt(repo, phase, sig):
    child = subprocess.Popen(['bash','tests/ci/run','interrupt-'+phase,os.environ['tree'],'',str(Path.home())], cwd=repo,
                             stdout=subprocess.PIPE, start_new_session=True)
    try:
        for line in child.stdout:
            if line.startswith(b'CONTROL '):
                label = 's37.owner='+line.decode().split()[1]
                break
        else:
            raise RuntimeError('interruption fixture failed')
        filters = ['--filter','label='+label]
        for _ in range(240):
            ids = docker('ps','-q', *filters, '--filter','label=s37.phase='+phase)
            if ids:
                time.sleep(.5)
                child.send_signal(sig)
                break
            time.sleep(.25)
        else:
            raise RuntimeError('interruption timeout')
        require(child.wait(timeout=35) in (130, 143, -sig), 'signal ignored')
        for kind in ('container','volume','network','image'):
            require(not docker(kind,'ls','-aq' if kind=='container' else '-q',*filters),'signal leak '+kind)
        print('PASS', sig.name, phase, flush=True)
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=100)


def symlink_control():
    with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
        root = Path(tmp)
        ci = root/'tests/ci'
        ci.mkdir(parents=True)
        shutil.copyfile(Path(__file__).with_name('run'), ci/'run')
        marker = root/'executed'
        script = root/'marker.py'
        script.write_text(f'from pathlib import Path; Path({str(marker)!r}).touch()')
        (ci/'resources.py').symlink_to(script)
        result = subprocess.run(['bash','tests/ci/run','guard','','',str(Path.home())], cwd=root, capture_output=True)
        require(result.returncode == 1 and b'Unsafe CI symlink' in result.stderr
                and not marker.exists(), 'symlink executed or not rejected')
        print('PASS resources symlink rejected without execution')


def expect_failure(action, message):
    try:
        action()
    except RuntimeError as err:
        require(message in str(err), 'unexpected control failure')
    else:
        raise RuntimeError('expected rejection')


def image_controls(foreign):
    # This child has its own HOME and owner. Its parent owns both sentinels.
    tag = os.environ['project']+'-interrupted'
    root = Path.home()
    (root/'Dockerfile').write_text('FROM scratch\nCOPY marker /marker\n')
    (root/'marker').touch()
    try:
        try:
            build(tag+'-failed', ['-f',str(root/'absent'),str(root)])
        except subprocess.CalledProcessError:
            require(journal(tag+'-failed').exists(), 'missing build intent')
        else:
            raise RuntimeError('unexpected build success')
        cleanup()
        print('PASS failed build without image')
        # A foreign tag has appeared after reservation. Even a matching IID
        # must not authorize its deletion under a different owner.
        conflict = journal(foreign)
        conflict.touch()
        foreign_id = docker('image','inspect','-f','{{.Id}}',foreign)
        conflict.with_suffix('.id').write_bytes(foreign_id)
        expect_failure(cleanup, 'image')
        require(docker('image','inspect','-f','{{.Id}}',foreign) == foreign_id, 'foreign image changed')
        conflict.unlink()
        conflict.with_suffix('.id').unlink()
        print('PASS foreign tag preserved')
        build(tag, ['--network=none',str(root)])
        intent = journal(tag)
        record = intent.with_suffix('.id')
        iid = image_id(tag)
        build(tag, ['--invalid-build-option'])
        require(image_id(tag) == iid, 'reuse failed')
        print('PASS verified reuse without rebuild')
        record.unlink()
        intent.unlink()
        try:
            expect_failure(cleanup, 'remaining')
            require(image_id(tag) == iid, 'deleted by label alone')
        finally:
            intent.touch()
        expect_failure(lambda: build(tag, []), 'collision')
        cleanup()
        vacant(tag)
        print('PASS independent label sweep and intent without IID')
        intent.unlink()
        build(tag, ['--network=none',str(root)])
        record.write_bytes(b'sha256:truncated')
        expect_failure(cleanup, 'image')
        vacant(tag)
        record.unlink()
        print('PASS corrupt IID reported and owned tag removed')
    finally:
        cleanup()


def controls(repo):
    name = 's37'+secrets.token_hex(12)
    volume = name+'_ca-client'
    preflight(name)
    docker('volume','create','--label',owner(),volume)
    original = docker('volume','inspect',volume)
    symlink_control()
    tag = os.environ['project']+'-foreign'
    intent = reserve(tag)
    iid = image_id(os.environ['project']+'-config')
    docker('image','tag',iid,tag)
    record = intent.with_suffix('.id')
    record.write_bytes(iid)
    try:
        with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
            subprocess.run([sys.executable,'-B',__file__,'images',tag], check=True,
                           env=dict(os.environ, HOME=tmp, owner=secrets.token_hex(16)))
        require(image_id(os.environ['project']+'-config') == iid, 'independent image changed')
        print('PASS independent image preserved')
        require(subprocess.run(['bash','tests/ci/run','fail-id','','',str(Path.home())], cwd=repo).returncode == 73,
                'generator failure masked')
        for fn, arg in ((preflight,name),(vacant,tag)):
            try:
                fn(arg)
            except RuntimeError as err:
                require('collision' in str(err),'wrong collision')
            else:
                raise RuntimeError('collision accepted')
        for failure in ('list','remove'):
            control = name+'-'+failure
            for _ in range(2):
                docker('create','--label',owner(),'--label','com.docker.compose.project='+control,
                       '--network=none','node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f','true')
            injected = False
            def flaky(*args):
                nonlocal injected
                if not injected and args[0] == ('container' if failure == 'list' else 'rm'):
                    injected = True
                    raise RuntimeError('injected')
                return docker(*args)
            try:
                cleanup(control, flaky)
            except RuntimeError:
                require(injected and not occupied(control), 'cleanup retry failed')
            else:
                raise RuntimeError('masked cleanup failure')
        for phase in ('bootstrap','copy'):
            for sig in (signal.SIGTERM,signal.SIGINT):
                interrupt(repo, phase, sig)
        require(original == docker('volume','inspect',volume), 'sentinel changed')
        print('PASS collisions, list/remove failures and sentinel survival')
    finally:
        require(image_id(tag) == iid, 'sentinel image changed')
        # Leave the registered alias for the same owner-checked outer sweep.


if __name__ == '__main__':
    {'images': image_controls, 'preflight': preflight, 'verify': verify, 'controls': controls}[sys.argv[1]](sys.argv[2])
