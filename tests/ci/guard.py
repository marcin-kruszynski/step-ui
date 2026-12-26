"""Closed lab policy. Only generated local endpoints and disposable storage."""
import contextlib
import json
import secrets
import signal
from resources import cleanup, docker, owner as run_owner
import sys

POLICY = dict(ca='https://127.0.0.1:9000', login='local', mounts=[], external=False)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def occupied(project):
    for kind in ('container', 'volume', 'network'):
        if docker(kind, 'ls', '-aq' if kind == 'container' else '-q', '--filter', 'label=com.docker.compose.project='+project):
            return True
    return False


@contextlib.contextmanager
def project(policy):
    name = 's37'+secrets.token_hex(10)
    validate(name, policy)
    label = 'com.docker.compose.project='+name
    owner = run_owner()
    try:
        yield name, ['--label', label, '--label', owner, '--log-driver=none']
    finally:
        cleanup(name)
        require(not occupied(name), 'cleanup incomplete')


def validate(name, policy):
    require(policy == POLICY, 'unsafe configuration')
    require(not occupied(name), 'occupied project')


LOCAL_OIDC = dict(OIDC_ISSUER_URL='http://127.0.0.1:9901', OIDC_CLIENT_ID='lab',
                  OIDC_CLIENT_SECRET_FILE='/login/pass', OIDC_VIEWER_GROUP='readers',
                  OIDC_REDIRECT_URL='http://localhost:8080/api/auth/oidc/callback')


def check_run(args, owned, network, anchor):
    # No host paths, inherited environments, implicit volumes or external DNS.
    require(network == 'none' or (anchor and network == 'container:'+anchor), 'unsafe network')
    index = 0
    while index < len(args) and args[index].startswith('-'):
        option = args[index]
        if option in ('-d','-i'):
            index += 1
            continue
        require(option in ('--mount','-v','-e','--tmpfs','--user','--entrypoint')
                and index+1<len(args), 'unknown or incomplete Docker option')
        value = args[index+1]
        if option == '--tmpfs':
            require(value in ('/tmp','/home/step','/escrow'), 'unsafe tmpfs')
        if option == '--entrypoint':
            require(value == '/bin/bash', 'unsafe entrypoint')
        if option == '--user':
            require(value.replace(':','',1).isdecimal(), 'unsafe user')
        if option == '--mount':
            require(args[index+1] in {'type=volume,source='+v+',target=/app/data,volume-nocopy' for v in owned}, 'unsafe mount')
        if option == '-v':
            source, target, *mode = args[index+1].split(':')
            require(source in owned and target.startswith('/') and mode in ([], ['ro']), 'unsafe mount')
        if option == '-e':
            require('=' in value, 'inherited environment')
            key, value = value.split('=', 1)
            require(not key.startswith('OIDC_') or (anchor and network == 'container:'+anchor and
                    (LOCAL_OIDC.get(key) == value or (key=="OIDC_REDIRECT_URL" and value=="https://localhost:8443/api/auth/oidc/callback"))), 'unsafe login')
            if key == 'CA_URL':
                require(value == POLICY['ca'] or (anchor and network=='container:'+anchor and
                        value=='https://localhost:9443'), 'unsafe CA')
        index += 2
    require(index < len(args) and args[index], 'missing image')


def official_ca():
    from pathlib import Path
    arch=docker("version","--format","{{.Server.Arch}}").decode().strip()
    lock=json.loads((Path(__file__).resolve().parents[2]/"scripts/issuer.json").read_text())[arch]
    return "smallstep/step-ca@"+lock["manifest"]

def check_image(image, allowed):
    volumes = json.loads(docker('image', 'inspect', '-f', '{{json .Config.Volumes}}', image))
    require(set(volumes or {}) <= allowed, 'unexpected image volume')


def interrupt(*_):
    raise SystemExit(130)


for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
    signal.signal(sig, interrupt)


def fingerprint(actual, expected):
    require(actual and actual == expected, 'root mismatch')


if __name__ == '__main__':
    if sys.argv[1:] == ['negative']:
        with project(POLICY) as (_, flags):
            fingerprint(docker('run', *flags, '--network=none', 'node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f', 'echo', 'fake'), b'wrong')
    check_run(['-v', 'data:/state:ro', '-e', 'CA_URL='+POLICY['ca'],
               '-e', 'OIDC_ISSUER_URL='+LOCAL_OIDC['OIDC_ISSUER_URL'], 'image'],
              {'data'}, 'container:local', 'local')
    for path in ('/tmp', '/home/step', '/escrow'):
        check_run(['--tmpfs', path, 'image'], set(), 'none', None)
    for args, network, reason in [
            (['-v', '/:/host', 'image'], 'none', 'unsafe mount'),
            (['-v', 'foreign:/state', 'image'], 'none', 'unsafe mount'),
            *[([arg, 'image'], 'none', 'unknown or incomplete Docker option') for arg in (
                '--volume=/:/x', '--mount=type=bind,src=/,dst=/x', '-v/:/x',
                '--env=CA_URL=https://remote.invalid', '-eHOME', '--network=host',
                '--privileged', '--env-file=x', '--pid=host', '--dns=127.0.0.1')],
            (['-e', 'HOME', 'image'], 'none', 'inherited environment'),
            (['--volume', '/:/x', 'image'], 'none', 'unknown or incomplete Docker option'),
            (['-e', 'CA_URL=https://remote.invalid', 'image'], 'none', 'unsafe CA'),
            (['-e', 'OIDC_ISSUER_URL=https://remote.invalid', 'image'], 'none', 'unsafe login'),
            (['--tmpfs', '/etc', 'image'], 'none', 'unsafe tmpfs'),
            (['image'], 'bridge', 'unsafe network'),
            (['-i'], 'none', 'missing image')]:
        try:
            check_run(args, set(), network, None)
        except RuntimeError as err:
            require(str(err) == reason, 'wrong rejection for '+reason)
        else:
            raise RuntimeError('invalid run accepted')
    with project(POLICY) as (other, flags):
        sentinel = docker('create', *flags, '--network=none', 'node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f', 'true')
        for change in ({}, dict(external=True), dict(mounts=['/']), dict(ca='remote'), dict(login='remote')):
            try:
                validate(other if not change else 'unused', POLICY | change)
            except RuntimeError as err:
                require(str(err) == ('unsafe configuration' if change else 'occupied project'), 'wrong rejection')
            else:
                raise RuntimeError('accepted unsafe input')
        try:
            with project(POLICY) as (test, flags):
                fingerprint(docker('run', *flags, '--network=none', 'node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f', 'echo', 'fake'), b'wrong')
        except RuntimeError as err:
            require(str(err) == 'root mismatch', 'unexpected failure')
        else:
            raise RuntimeError('missed mismatch')
        require(not occupied(test) and docker('inspect', '-f', '{{.Id}}', sentinel) == sentinel, 'scope')
    try:
        with project(POLICY) as (interrupted, flags):
            docker('run', '-d', *flags, '--network=none', 'node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f', 'sleep', '60')
            signal.raise_signal(signal.SIGTERM)
    except SystemExit as exc:
        require(exc.code == 130 and not occupied(interrupted), 'signal cleanup')
    else:
        raise RuntimeError('signal ignored')
    print('PASS isolation, controlled root mismatch and cleanup')
