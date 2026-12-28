"""Serve exactly one verified OCI graph on an ephemeral loopback socket."""
from contextlib import contextmanager
import io
import re
import time
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile

import material
import oci
from policy import require, VERSION
from transport import Registry, request, transfer


@contextmanager
def loopback(repo):
    with tempfile.TemporaryDirectory() as work:
        log = Path(work)/'registry.log'
        with log.open('wb') as out:
            server = sp.Popen(['crane','registry','serve','--address','127.0.0.1:0','--disk',work],
                              stdout=out,stderr=out)
        try:
            for _ in range(100):
                match = re.search(r'serving on port ([0-9]+)',log.read_text())
                if match:
                    break
                require(server.poll() is None, 'registry process')
                time.sleep(0.1)
            require(match, 'registry timeout')
            host = '127.0.0.1:'+match[1]
            prefix = '/v2/'+repo+'/'
            reg = Registry('http://'+host+prefix,lambda *a:request(*a,loopback=True))
            yield reg,host+'/'+repo,log
        finally:
            server.terminate()
            server.wait(timeout=10)


@contextmanager
def serve(layout, index):
    oci.validate(index, lambda d,k:(layout/oci.blob(d)).read_bytes(), VERSION)
    repo = 's44-'+secrets.token_hex(12)
    target = oci.sha(index)
    with loopback(repo) as (reg,base,log):
        prefix = '/v2/'+repo+'/'
        require(transfer(reg,layout)==index, 'registry transfer')
        reg.put(VERSION,oci.INDEX,index)
        require(reg.get(VERSION,oci.INDEX)==index, 'lab tag')
        oci.validate(reg.get(target,oci.INDEX),reg.get,VERSION)
        start = log.stat().st_size
        yield base+'@'+target
        require('GET '+prefix+'manifests/'+target in log.read_text()[start:], 'no Docker index download')


def docker(*args):
    return sp.check_output(['docker',*args],text=True,timeout=240).strip()


@contextmanager
def pulled(root, ref, arch, config, run, index):
    """Use exactly the online generator. Substitute only the private registry authority and path."""
    require(not docker('image','ls','-q',ref.split('@')[0]), 'occupied lab repository')
    for ca in (False,True):
        material.unpack(io.BytesIO(material.installer(arch,ca,ref,config,run)),root/('install-ca' if ca else 'install'))
    try:
        flags = []
        if arch!=docker('version','--format','{{.Server.Arch}}'):
            overlay = root/'install/emulation.yml'
            overlay.write_text('services:\n  step-ui:\n    platform: linux/'+arch+'\n')
            flags = ['--override',overlay.name]
        sp.run(['bash','setup.sh',*flags,'pull'],cwd=root/'install',check=True,timeout=300,
               env=dict(os.environ,COMPOSE_PROJECT_NAME='s44'+secrets.token_hex(12)))
        image, = json.loads(docker('image','inspect','--platform','linux/'+arch,ref))
        entry, = [e for e in json.loads(index)['manifests'] if e['platform']['architecture']==arch]
        require(ref in image['RepoDigests'] and image['Architecture']==arch and image['Os']=='linux'
                and ref.endswith('@'+oci.sha(index)) and image['Id']==entry['digest'], 'pull identity')
        print('PASS registry pull',ref,arch,config,flush=True)
        yield entry
    finally:
        # Never remove an image ID or an unrelated tag.
        result = sp.run(['docker','image','inspect',ref],capture_output=True)
        if result.returncode==0:
            current, = json.loads(result.stdout)
            require(ref in current['RepoDigests'], 'changed lab reference')
            docker('image','rm',ref)


def native(work, arch):
    import lab
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with (work/'release.tar').open('rb') as f:
            material.unpack(f,root/'material')
        package = root/'material'
        run = os.environ['RUN_ID']
        index = material.verify(package,os.environ['REV'],os.environ['TREE'],run)
        require(index==(work/'candidate/ui.index').read_bytes(), 'different native index')
        config = json.loads((package/arch/'ui.provenance.json').read_bytes())['config']
        if os.environ.get('GITHUB_SHA'):
            # Reuse the already verified export. Migration logs in through
            # the API and needs neither Chromium nor the private update pair.
            sp.run([sys.executable,'-B',Path(__file__).with_name('compose_trial.py'),
                    work/'candidate',arch],check=True,env=dict(os.environ,TRIAL_MATERIAL=str(package)))
        with serve(package/'oci',index) as ref, pulled(root,ref,arch,config,run,index) as entry:
            lab.test(root,arch,False,False,'ec-p384',mode='external-wizard',online=(ref,entry))
            lab.test(root,arch,True,False,'ec-p384',mode='online-lab-ca',online=(ref,entry))


if __name__=='__main__':
    native(Path(sys.argv[1]),sys.argv[2])
