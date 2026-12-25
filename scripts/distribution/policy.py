import re


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def plan(version, tag, commit, expected, target, checked, existing, product='ui'):
    require(re.fullmatch('[a-f0-9]{40}', commit) and commit == expected, 'revision')
    require(re.fullmatch('sha256:[a-f0-9]{64}', target) and target == checked, 'digest')
    require(tag not in existing, 'overwrite')
    if product == 'ui':
        require(re.fullmatch(r'4\.0\.\d+(-(dev|rc\.\d+))?', version), 'version')
        require(tag == 'v'+version or ('-' not in version and tag in ('4','4.0','latest')), 'channel')
    else:
        raise ValueError('only the UI is built')
    return ('ghcr.io/marcin-kruszynski/step-ui',tag,target)


def refused(fn, *args):
    try:
        fn(*args)
    except ValueError as e:
        print('Rejected', e)
        return
    raise RuntimeError('invalid input accepted')


if __name__ == '__main__':
    c, d = 'a'*40, 'sha256:'+'1'*64
    args = ['4.0.0','v4.0.0',c,c,d,d,[]]
    print('Plan only', plan(*args))
    for pos, value in [(1,'v4.0.1'),(2,'uncommitted'),(3,'b'*40),(4,'sha256:'+'2'*64),(6,['v4.0.0'])]:
        bad = args.copy()
        bad[pos] = value
        refused(plan,*bad)
    for v in ['4.0.0-dev','4.0.0-rc.1']:
        for tag in ['4','4.0','latest']:
            refused(plan,v,tag,*args[2:])
