import json
from pathlib import Path
import platform
import statistics
import time
from resources import docker


def metadata(prefix):
    print('Host', platform.system(), platform.release(), platform.machine(),
          docker('info', '-f', '{{.NCPU}} CPUs {{.MemTotal}} bytes Engine {{.ServerVersion}}').decode())
    print('CPU', next(line.split(':')[1].strip() for line in open('/proc/cpuinfo') if line.startswith('model name')))
    print('Docker CLI', docker('version', '-f', '{{.Client.Version}}').decode(),
          docker('buildx', 'version').decode(), 'Python', platform.python_version())
    for name in ['3.3.0-ca', '3.3.0-backend', '3.3.0-frontend', 'browser', 'caddy']:
        print(name, docker('image','inspect','-f','{{.Id}}',prefix+'-'+name).decode())
        info = json.loads((Path.home()/('image-'+prefix+'-'+name+'.json')).read_text())
        for item in info.get('buildx.build.provenance', {}).get('materials', []):
            if item['uri'].startswith('pkg:docker/'):
                print('Base', item['uri'].split('?')[0], item['digest']['sha256'])
    print('Images local, fresh volumes, no mutable build cache mounts, host page cache untouched')


def stable(**services):
    time.sleep(10)
    history = []
    for _ in range(10):
        rows = docker('stats','--no-stream','--no-trunc','--format','{{.ID}} {{.MemUsage}}', *services.values())
        stats = {}
        for line in rows.decode().splitlines():
            cid, usage, *_ = line.split()
            for suffix, scale in [('GiB',1024), ('MiB',1), ('KiB',1/1024)]:
                if usage.endswith(suffix):
                    stats[cid] = float(usage[:-len(suffix)])*scale
                    break
        sample = {key: stats[cid] for key, cid in services.items()}
        if 'API' in sample:
            sample['application'] = round(sample['API']+sample['UI'], 3)
        history.append(sample)
        print('MiB', sample, flush=True)
        if len(history) >= 3 and all(max(values)-min(values) <= .05*min(values)
                for values in zip(*(s.values() for s in history[-3:]))):
            print('Stable median MiB', {k: statistics.median(s[k] for s in history[-3:]) for k in sample})
            return
    raise RuntimeError('memory did not stabilize')
