"""A private job journal survives loss of a lab subprocess."""
import json
import os
from pathlib import Path
import re
import subprocess as sp
from policy import require

home=Path.home()


def docker(*args):
    return sp.check_output(['docker',*args],stderr=sp.DEVNULL,text=True,timeout=90).strip()


def container_fields(run, cid, *fields):
    """Project in Docker. A wizard container's Config.Env includes credentials."""
    fmt='['+','.join('{{json '+field+'}}' for field in fields)+']'
    values=json.loads(run('container','inspect','--format',fmt,cid))
    require(isinstance(values,list) and len(values)==len(fields),'invalid container inspection')
    return values


def verify_container(run, cid, service, expected, selected, network, manifest=None):
    fields=['.Image','.Config.Image','.HostConfig.PortBindings','.HostConfig.NetworkMode']
    if manifest is not None:
        fields.append('.ImageManifestDescriptor')
    image,ref,ports,mode,*descriptor=container_fields(run,cid,*fields)
    require(image==expected and ref==selected and ports in (None,{}) and mode==network,
            'runtime identity '+service)
    if manifest is not None:
        require(isinstance(descriptor[0],dict) and manifest.items() <= descriptor[0].items(),
                'runtime platform manifest '+service)


def reserve(name):
    require(re.fullmatch(r's40[a-f0-9]{20}',name),'owner')
    for kind in ('container','network','volume'):
        require(not docker(kind,'ls','-aq' if kind=='container' else '-q','--filter','label=s40.owner='+name),'owner collision')
    (home/('owner-'+name)).touch(exist_ok=False)


def sweep(name):
    require(re.fullmatch(r's40[a-f0-9]{20}',name) and (home/('owner-'+name)).is_file(),'owner intent')
    failed=False
    for attempt in range(3):
        for kind in ('container','volume','network'):
            try:
                ids=docker(kind,'ls',*(['--no-trunc'] if kind=='container' else []),
                           '-aq' if kind=='container' else '--quiet','--filter','label=s40.owner='+name).split()
            except Exception:
                failed=True
                continue
            if attempt==2:
                failed |= bool(ids)
                continue
            for obj in ids:
                try:
                    if kind=='container':
                        cid,owner=container_fields(docker,obj,'.Id','(index .Config.Labels "s40.owner")')
                        require(cid==obj and owner==name,'owner changed')
                        docker('rm','-fv',cid)
                    else:
                        item,=json.loads(docker(kind,'inspect',obj))
                        require(item['Labels'].get('s40.owner')==name,'owner changed')
                        docker(kind,'rm',obj)
                except Exception:
                    failed=True
    require(not failed,'resource cleanup '+name)
    (home/('owner-'+name)).unlink()


def images():
    errors=[]
    for intent in home.glob('*.intent'):
        ref=intent.stem
        try:
            require(re.fullmatch('s40-'+re.escape(os.environ['RUN_ID'])+'-(ui|previous):(amd64|arm64)',ref),'tag')
            current=docker('image','ls','--no-trunc','-q',ref)
            if current:
                item,=json.loads(docker('image','inspect',ref))
                record=json.loads(intent.read_text())
                require(item['Id']==current and item['Config']['Labels']==record['labels']
                        and item['RootFS']['Layers']==record['layers'],'foreign image')
                journal=home/(ref+'.iid')
                if journal.exists():
                    require(journal.read_text()==current,'changed image')
                require(docker('image','ls','--no-trunc','-q',ref)==current,'tag moved')
                docker('image','rm',ref)
                require(not docker('image','ls','-q',ref),'image leak')
            intent.unlink()
        except Exception:
            errors.append(ref)
    require(not errors,'image cleanup '+str(errors))


def cleanup():
    failures=[]
    for p in home.glob('owner-*'):
        try:
            sweep(p.name[6:])
        except Exception:
            failures.append(p.name)
    images()
    require(not failures,'resource cleanup '+str(failures))
    print('PASS journal cleanup')


if __name__=='__main__':
    cleanup()
