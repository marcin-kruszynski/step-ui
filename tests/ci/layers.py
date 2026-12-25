"""Count unique compressed blobs from local linux/amd64 OCI manifests."""
import json
import subprocess
import sys
import tarfile

prefix = sys.argv[1]
app = {}
for part in ('backend', 'frontend', 'ca', 'caddy', 'current-backend'):
    tag = prefix + '-' + ('' if part == 'caddy' else '3.3.0-') + part
    if part=='current-backend':
        tag=prefix+'-'+part
    documents = {}
    with subprocess.Popen(['docker', 'image', 'save', tag], stdout=subprocess.PIPE) as process:
        with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
            for member in archive:
                if member.isfile() and member.size < 1024*1024:
                    try:
                        documents[member.name.split('/')[-1]] = json.load(archive.extractfile(member))
                    except (ValueError, UnicodeError):
                        pass
        while process.stdout.read(1024*1024):
            pass
        if process.wait():
            sys.exit('image save failed')

    def resolve(desc):
        doc = documents[desc['digest'].split(':')[1]]
        if 'layers' in doc:
            cfg = documents[doc['config']['digest'].split(':')[1]]
            if (cfg.get('os'), cfg.get('architecture')) == ('linux', 'amd64'):
                yield doc['layers']
        else:
            for child in doc['manifests']:
                yield from resolve(child)

    layers, = [items for item in documents['index.json']['manifests'] for items in resolve(item)]
    if not all(layer['mediaType'].endswith(('gzip', 'zstd')) for layer in layers):
        sys.exit('uncompressed layer')
    sizes = {layer['digest']: layer['size'] for layer in layers}
    print(part, len(sizes), sum(sizes.values()), flush=True)
    if part in ('backend', 'frontend'):
        app.update(sizes)
print('application', len(app), sum(app.values()))
