"""Private handoff from the sealed stage. Only assets/ is for release users."""
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile

import oci
from installer import write_installer
from policy import require, VERSION, IMAGE, REPO
from proof import digest

# No previous image, test key, credential, test installer or issuer image.
REPORTS = ('ui.build.json', 'ui.provenance.json', 'ui.cdx.json', 'ui.scan.json',
           'dependencies.json', 'db.json', 'scan-proof.json', 'issuer-proof.json')


def pack(root, output):
    """Portable modes, stable tar headers and a closed list of regular files."""
    with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(root.rglob('*')):
            require(not path.is_symlink(), 'link in package')
            if path.is_dir():
                continue
            require(path.is_file() and path.stat().st_nlink==1, 'not a private file')
            item = tarfile.TarInfo(path.relative_to(root).as_posix())
            item.mode = 0o755 if item.name=='setup.sh' else 0o644
            item.size = path.stat().st_size
            with path.open('rb') as f:
                tar.addfile(item, f)


def unpack(file, root):
    root.mkdir(mode=0o700)
    with tarfile.open(fileobj=file, mode='r:') as tar:
        for entry in tar:
            name = Path(entry.name)
            require(entry.isfile() and entry.name==name.as_posix() and not name.is_absolute()
                    and '..' not in name.parts and entry.mode==(0o755 if entry.name=='setup.sh' else 0o644),
                    'unsafe archive path or mode')
            path = root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as f:
                shutil.copyfileobj(tar.extractfile(entry), f)
            path.chmod(entry.mode)


def sums(files):
    return ''.join(f'{digest(path)}  {name}\n' for name,path in sorted(files.items())).encode()


def archive_name(arch, ca):
    return f'Step-UI-{VERSION}-linux-{arch}-{"lab-ca" if ca else "external"}.tar'


def installer(arch, ca, ref, config, run):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)/'installer'
        write_installer(folder, arch, ref, config, ca, run)
        out = io.BytesIO()
        pack(folder, out)
        return out.getvalue()


def source(revision, tree, run, index):
    return dict(repository=REPO, revision=revision, tree=tree, run=run,
                version=VERSION, index=oci.sha(index))


def build(work, revision, tree, run):
    root = work/'material'
    root.mkdir()
    index = oci.export(work, root/'oci', revision, tree, run)
    (root/'source.json').write_bytes(oci.encode(source(revision, tree, run, index)))
    assets = root/'assets'
    assets.mkdir()
    for arch in oci.ARCHES:
        folder = root/arch
        folder.mkdir()
        for name in REPORTS:
            shutil.copyfile(work/arch/name, folder/name)
        config = json.loads((folder/'ui.provenance.json').read_bytes())['config']
        for ca in (False, True):
            data = installer(arch, ca, IMAGE+'@'+oci.sha(index), config, run)
            (assets/archive_name(arch,ca)).write_bytes(data)
        shutil.copyfile(folder/'ui.cdx.json', assets/f'step-ui-{arch}.cdx.json')
    (assets/'SHA256SUMS').write_bytes(sums({p.name:p for p in assets.iterdir()}))
    (root/'SHA256SUMS').write_bytes(sums({p.relative_to(root).as_posix():p for p in root.rglob('*') if p.is_file()}))
    verify(root, revision, tree, run)
    with (work/'release.tar').open('xb') as output:
        pack(root, output)


def verify(root, revision, tree, run):
    layout = root/'oci'
    index = (layout/'index.json').read_bytes()
    require(json.loads((root/'source.json').read_bytes())==source(revision, tree, run, index), 'source mismatch')
    require(json.loads((layout/'oci-layout').read_bytes())=={'imageLayoutVersion':'1.0.0'}, 'OCI layout')
    refs, configs = oci.validate(index, lambda d,k:(layout/oci.blob(d)).read_bytes(), VERSION, revision, tree, run)
    expected = {'source.json','oci/index.json','oci/oci-layout'} | {'oci/'+oci.blob(d) for d in refs}
    assets = {}
    for arch, entry in zip(oci.ARCHES, json.loads(index)['manifests']):
        folder = root/arch
        expected.update(arch+'/'+f for f in REPORTS)
        def read(name):
            return json.loads((folder/name).read_bytes())
        prov = read('ui.provenance.json')
        scan = read('scan-proof.json')
        issuer = read('issuer-proof.json')
        require((issuer['tree'], issuer['revision'], issuer['platform'], issuer['status'])==
                (tree, revision, arch, 'pass'), 'issuer proof')
        for record in (prov,scan):
            require((record['revision'], record['tree'], record['run'], record['arch'])==
                    (revision,tree,run,arch), 'mixed handoff')
        require(prov['product']=='ui' and prov['config']==configs[arch] and prov['footer']==VERSION
                and prov['manifest']==entry['digest'] and prov['build']==digest(folder/'ui.build.json')
                and read('ui.build.json')['containerimage.digest']==entry['digest'], 'build subject')
        for name in ('ui.provenance.json','ui.cdx.json','ui.scan.json','db.json','dependencies.json'):
            require(scan['reports'][name]==digest(folder/name), 'scan proof')
        require(read('ui.scan.json')['Metadata']['ImageID']==configs[arch] and
                any(x['name']=='aquasecurity:trivy:ImageID' and x['value']==configs[arch]
                    for x in read('ui.cdx.json')['metadata']['component']['properties']), 'scan/SBOM subject')
        sbom = f'step-ui-{arch}.cdx.json'
        assets[sbom] = root/'assets'/sbom
        require(digest(assets[sbom])==digest(folder/'ui.cdx.json'), 'SBOM mismatch')
        for ca in (False,True):
            name = archive_name(arch,ca)
            assets[name] = root/'assets'/name
            require(assets[name].read_bytes()==installer(arch,ca,IMAGE+'@'+oci.sha(index),configs[arch],run),
                    'installer archive changed')
    require((root/'assets/SHA256SUMS').read_bytes()==sums(assets), 'asset checksums')
    expected.update('assets/'+name for name in [*assets,'SHA256SUMS'])
    files = {p.relative_to(root).as_posix():p for p in root.rglob('*') if not p.is_dir()}
    require(set(files)==expected|{'SHA256SUMS'} and all(not p.is_symlink() and p.is_file() and
            p.stat().st_nlink==1 for p in root.rglob('*') if not p.is_dir()), 'unexpected material')
    require(files.pop('SHA256SUMS').read_bytes()==sums(files), 'material checksums')
    return index


if __name__=='__main__':
    build(Path(sys.argv[1]),os.environ['REV'],os.environ['TREE'],os.environ['RUN_ID'])
