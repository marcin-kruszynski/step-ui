"""Owner-scoped fallback for the outer runner and each nested lab."""
import os
import re
import subprocess
import sys
from pathlib import Path


def docker(*args, data=None, timeout=60):
    return subprocess.run(['docker', *args], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout, check=True,
                          env={'PATH': '/usr/bin:/bin:/usr/local/bin', 'HOME': '/nonexistent',
                               'DOCKER_HOST': 'unix:///var/run/docker.sock'}).stdout.strip()


def owner():
    value = os.environ['owner']
    if not re.fullmatch('[a-f0-9]{32}', value):
        raise ValueError('invalid owner')
    return 's37.owner='+value


def cleanup(project=None, call=docker):
    filters = ['--filter', 'label='+owner()]
    if project:
        filters += ['--filter', 'label=com.docker.compose.project='+project]
    errors = []

    def attempt(*args):
        try:
            return call(*args).decode().split()
        except (OSError, subprocess.SubprocessError, RuntimeError):
            errors.append(args[:2])
            return []

    for retry in range(3):
        for kind in ('container', 'volume', 'network'):
            opts = ['-aq', '--no-trunc'] if kind == 'container' else ['-q']
            for obj in attempt(kind, 'ls', *opts, *filters):
                if retry == 2:
                    errors.append(('remaining', kind))
                elif kind == 'container':
                    attempt('rm', '-fv', obj)
                else:
                    if attempt(kind, 'inspect', '-f', '{{index .Labels "s37.owner"}}', obj) == [os.environ['owner']]:
                        attempt(kind, 'rm', obj)
                    else:
                        errors.append(('ownership', kind))
    if not project:
        for intent in Path.home().glob('image-*.intent'):
            try:
                remove_image(intent, call)
            except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
                errors.append(('image', 'cleanup'))
        # Detect leaks even if the journal itself was lost. Never delete by label alone.
        if attempt('image', 'ls', '-aq', '--no-trunc', *filters):
            errors.append(('image', 'remaining'))
    if errors:
        raise RuntimeError('cleanup failed: '+str(errors))


def journal(tag):
    prefix = os.environ['project']
    if not re.fullmatch(r's37[a-f0-9]{24}', prefix) or not re.fullmatch(
            re.escape(prefix)+r'-[a-z0-9][a-z0-9.-]*', tag):
        raise ValueError('invalid image name')
    return Path.home()/('image-'+tag+'.intent')


def vacant(tag):
    if docker('image', 'ls', '-q', tag+':latest'):
        raise RuntimeError('image collision')


def reserve(tag):
    intent = journal(tag)
    vacant(tag)
    intent.touch(exist_ok=False)
    return intent


def image_id(tag, call=docker):
    ref = tag+':latest'
    iid = call('image', 'ls', '-q', '--no-trunc', ref)
    if not iid:
        return None
    if not re.fullmatch(rb'sha256:[a-f0-9]{64}', iid):
        raise RuntimeError('ambiguous image')
    actual = call('image', 'inspect', '-f', '{{.Id}} {{index .Config.Labels "s37.owner"}}', ref)
    if actual != iid+b' '+os.environ['owner'].encode():
        raise RuntimeError('image owner or ID changed')
    return iid


def remove_image(intent, call=docker):
    tag = intent.name[6:-7]
    if journal(tag) != intent:
        raise ValueError('unexpected image record')
    current = image_id(tag, call)
    damaged = False
    for suffix in ('.id', '.pending'):
        record = intent.with_suffix(suffix)
        if not record.exists():
            continue
        saved = record.read_bytes().strip()
        if not re.fullmatch(rb'sha256:[a-f0-9]{64}', saved):
            damaged = True
        elif saved != current:
            raise RuntimeError('image replaced or missing')
    if current:
        # A partial IID is not authority to delete. Recheck the exact owned ref.
        if image_id(tag, call) != current:
            raise RuntimeError('image changed')
        call('image', 'rm', tag+':latest')
        if call('image', 'ls', '-q', tag+':latest'):
            raise RuntimeError('image still tagged')
    if damaged:
        raise RuntimeError('incomplete image ID')


def build(tag, args):
    intent = journal(tag)
    record = intent.with_suffix('.id')
    if record.exists():
        if not intent.is_file() or image_id(tag) != record.read_bytes().strip():
            raise RuntimeError('image replaced')
        return
    reserve(tag)
    pending = intent.with_suffix('.pending')
    subprocess.run(['docker','build','--label',owner(),'--iidfile',str(pending),
                    '--metadata-file',str(intent.with_suffix('.json')), '-t',tag,*args],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if image_id(tag) != pending.read_bytes().strip():
        raise RuntimeError('image ID mismatch')
    # Only a successfully completed, verified build may be reused.
    pending.replace(record)


if __name__ == '__main__':
    if sys.argv[1] == 'cleanup':
        cleanup()
    else:
        build(sys.argv[1], sys.argv[2:])
