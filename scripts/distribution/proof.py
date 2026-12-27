import hashlib
import json
import os
from pathlib import Path
import re
from policy import require



def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):
            h.update(chunk)
    return h.hexdigest()


def build_proof(root,p,a,record):
    path=root/(p+'.build.json')
    result=json.loads(path.read_text())
    require(result['containerimage.config.digest']==record['config'],p+' build config')
    prov=result['buildx.build.provenance']
    args=prov['invocation']['parameters']['args']
    target=result['containerimage.descriptor']['platform']
    require(target['architecture']==a and target['os']=='linux' and
            args['build-arg:APP_VERSION']==record['footer'] and
            args['build-arg:SOURCE_TREE']==record['tree'] and
            args['build-arg:GIT_SHA']==record['revision'] and args['label:io.step-ui.run']==record['run'],p+' build arguments')
    recipe=Path('Dockerfile')
    bases=set(re.findall(r'@sha256:([a-f0-9]{64})',recipe.read_text()))
    materials=prov['materials']
    require(bases and bases=={m['digest']['sha256'] for m in materials if m['uri'].startswith('pkg:docker/')},p+' materials')
    record.update(build=digest(path),recipeHash=digest(recipe),buildPlatform=prov['invocation']['environment']['platform'],
                  manifest=result['containerimage.digest'])


def runtime(record,meta,a):
    packages={key.split(':')[0]:v for key,v in (line.split() for line in meta['runtime.packages'].splitlines())}
    require({'glibc-2.44','ld-linux-2.44','openssl-4.0','openssl-4.0-libssl','openssl-4.0-libcrypto','ca-certificates-bundle','busybox'}<=set(packages),'runtime package list')
    expected={'openssl','libssl.so.4','libcrypto.so.4','libc.so.6',
              'ld-linux-x86-64.so.2' if a=='amd64' else 'ld-linux-aarch64.so.1'}
    paths=set()
    for line in meta['runtime.files'].splitlines():
        value,path=line.split()
        paths.add(Path(path).name)
        require(record['files'][path.lstrip('/')]=='sha256:'+value,'library digest '+path)
    require(paths==expected,'loader/library coverage')
    record['packages']=packages
