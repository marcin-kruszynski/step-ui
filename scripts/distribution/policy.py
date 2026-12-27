"""Stable releases only. The checkout supplies the one expected version."""
from pathlib import Path
import re

REPO = 'marcin-kruszynski/step-ui'
SOURCE = 'https://github.com/'+REPO
IMAGE = 'ghcr.io/'+REPO
VERSION = (Path(__file__).resolve().parents[2]/'VERSION').read_text().strip()


def require(ok, reason):
    if not ok:
        error = ValueError(reason)
        if re.fullmatch(r'[A-Za-z ,/-]{1,100}', reason):
            error.operator_message = reason
        raise error


PREVIOUS = '4.0.1-0'


def upgrade(previous, current):
    # SemVer orders numeric prerelease identifiers before non-numeric ones.
    require((previous, current) == ('4.0.1-0', '4.0.1-dev'), 'wrong local upgrade pair')
    return previous


def publication(version):
    stable(version)
    require(version != '4.0.0', 'withdrawn release')
    require(version == VERSION, 'only this UI version')


def stable(version):
    require(re.fullmatch(r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}', version), 'stable version')
    return tuple(map(int, version.split('.')))


def tags(version):
    major, minor, _ = stable(version)
    return ('v'+version, version), (f'{major}.{minor}', str(major), 'latest')


def plan(version, tag, commit, expected, target, checked, existing, product='ui'):
    require(re.fullmatch('[a-f0-9]{40}', commit) and commit == expected, 'revision')
    require(re.fullmatch('sha256:[a-f0-9]{64}', target) and target == checked, 'digest')
    require(tag not in existing, 'overwrite')
    require(product == 'ui' and version == VERSION, 'only this UI version')
    publication(version)
    fixed, moving = tags(version)
    require(tag in fixed + moving, 'channel')
    return IMAGE, tag, target


def refused(fn, *args):
    try:
        fn(*args)
    except ValueError as e:
        print('Rejected', e)
        return
    raise RuntimeError('invalid input accepted')


if __name__ == '__main__':
    c, d = 'a'*40, 'sha256:'+'1'*64
    args = [VERSION, 'v'+VERSION, c, c, d, d, []]
    refused(plan,*args)
    refused(publication,'4.0.0')
    for pos, value in [(1,'v0.0.1'),(2,'uncommitted'),(3,'b'*40),(4,'sha256:'+'2'*64),(6,[args[1]])]:
        bad = args.copy()
        bad[pos] = value
        refused(plan,*bad)
    for v in [VERSION+'-dev', VERSION+'-rc.1']:
        refused(tags, v)
        for tag in ['v'+v, v, *tags('4.0.1')[1]]:
            refused(plan,v,tag,*args[2:])
