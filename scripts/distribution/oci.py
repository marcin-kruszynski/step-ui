"""Lossless BuildKit export. Only the two-platform index is constructed here."""
import hashlib
import json
from pathlib import Path
import re
import tarfile

from policy import require, SOURCE, VERSION, PREVIOUS, stable, upgrade

ARCHES = ('amd64', 'arm64')
OCI = 'application/vnd.oci.image.'
INDEX = OCI+'index.v1+json'
MANIFEST = OCI+'manifest.v1+json'
CONFIG = OCI+'config.v1+json'
LAYER = OCI+'layer.v1.tar+gzip'


def sha(data):
    return 'sha256:'+hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def blob(digest):
    require(re.fullmatch('sha256:[a-f0-9]{64}', digest), 'invalid OCI digest')
    return 'blobs/sha256/'+digest[7:]


def descriptor(data, kind):
    return dict(mediaType=kind, size=len(data), digest=sha(data))


def labels(config):
    return config['config']['Labels']


def validate(index, fetch, version, revision=None, tree=None, run=None, *, fixture=False):
    """Fetch by digest, never by a tag supplied in metadata."""
    if fixture:
        upgrade(version, VERSION)
    elif not (version == VERSION == '4.0.1-dev'):
        stable(version)
    doc = json.loads(index)
    require(doc['schemaVersion']==2 and doc['mediaType']==INDEX and len(doc['manifests'])==2, 'index')
    metadata = doc['annotations']
    require(metadata['org.opencontainers.image.source']==SOURCE and
            metadata['org.opencontainers.image.version']==version and
            (revision is None or metadata['org.opencontainers.image.revision']==revision), 'index source')
    refs = {}
    configs = {}

    def check(desc, kind):
        digest = desc['digest']
        blob(digest)
        raw = fetch(digest, kind)
        require(descriptor(raw, kind).items() <= desc.items() and not {'urls','data'} & desc.keys(),
                'wrong OCI object '+digest)
        refs[digest] = kind
        return raw

    for a, entry in zip(ARCHES, doc['manifests']):
        require(entry['platform']==dict(os='linux', architecture=a), 'index platform')
        manifest = json.loads(check(entry, MANIFEST))
        require(manifest['schemaVersion']==2 and manifest['mediaType']==MANIFEST and
                manifest['layers'], 'image manifest')
        cfg = json.loads(check(manifest['config'], CONFIG))
        configs[a] = manifest['config']['digest']
        require(cfg['os']=='linux' and cfg['architecture']==a and
                len(cfg['rootfs']['diff_ids'])==len(manifest['layers']), 'config platform or layers')
        fields = {'org.opencontainers.image.source':SOURCE, 'org.opencontainers.image.version':version,
                  'org.opencontainers.image.revision':revision, 'io.step-ui.tree':tree, 'io.step-ui.run':run}
        require(all(v is None or labels(cfg).get(k)==v for k,v in fields.items())
                and (labels(cfg).get('io.step-ui.fixture')=='previous' if fixture else 'io.step-ui.fixture' not in labels(cfg)), 'image source')
        for layer in manifest['layers']:
            check(layer, LAYER)
    return refs, configs


def export(work, dest, revision, tree, run, *, fixture=False):
    product, version = ('previous', PREVIOUS) if fixture else ('ui', VERSION)
    (dest/'blobs/sha256').mkdir(parents=True)
    descriptors = []
    for arch in ARCHES:
        folder = work/arch
        with tarfile.open(folder/(product+'.tar')) as archive:
            entry, = json.load(archive.extractfile('index.json'))['manifests']
            manifest = archive.extractfile(blob(entry['digest'])).read()
            require(entry['digest']==json.loads((folder/(product+'.build.json')).read_bytes())['containerimage.digest'],
                    'different build manifest')
            desc = descriptor(manifest, MANIFEST)
            require(desc.items() <= entry.items(), 'build descriptor')
            descriptors.append(dict(desc, platform=dict(os='linux', architecture=arch)))
            doc = json.loads(manifest)
            for item in (entry, doc['config'], *doc['layers']):
                name = blob(item['digest'])
                data = archive.extractfile(name).read()
                require(sha(data)==item['digest'], 'build blob')
                if not (dest/name).exists():
                    (dest/name).write_bytes(data)
    index = encode(dict(schemaVersion=2, mediaType=INDEX, manifests=descriptors,
                        annotations={'org.opencontainers.image.source':SOURCE,
                                     'org.opencontainers.image.version':version,
                                     'org.opencontainers.image.revision':revision}))
    validate(index, lambda d,k: (dest/blob(d)).read_bytes(), version, revision, tree, run, fixture=fixture)
    (dest/'index.json').write_bytes(index)
    (dest/'oci-layout').write_bytes(encode({'imageLayoutVersion':'1.0.0'}))
    return index
