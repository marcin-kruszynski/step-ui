"""Check the platform handoff inventory against the installers the kit delivers."""

import hashlib
import runpy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "scripts" / "distribution"
ENV = dict(RUN_ID="regression-transfer", TREE="synthetic-tree", REV="synthetic-revision")
ARCH = "amd64"


def package(root):
    """A synthetic package that carries exactly the directories kit.install writes."""
    sys.path.insert(0, str(DIST))
    import kit
    import transfer
    records = {}
    for product in kit.products:
        records[product] = dict(product=product, arch=ARCH, tree=kit.tree, revision=kit.rev, run=kit.run,
                                config="sha256:" + "0" * 64, labels={"io.step-ui.run": kit.run})
        for suffix in (".tar", ".build.json", ".cdx.json", ".scan.json"):
            (root / (product + suffix)).write_text("synthetic\n")
        (root / (product + ".provenance.json")).write_text(json.dumps(records[product], sort_keys=True))
    for name in ("db.json", "dependencies.json", "findings.tsv", "scan-proof.json"):
        (root / name).write_text("synthetic\n")
    (root / "issuer-proof.json").write_text(json.dumps(transfer.issuer_result(ARCH), sort_keys=True))
    kit.install(root, ARCH, records)
    return kit, transfer


def refused(call, reason):
    try:
        call()
    except ValueError as error:
        if str(error) != reason:
            raise SystemExit("unexpected refusal " + str(error))
        return
    raise SystemExit("accepted " + reason)


def versions(root):
    kit, _ = package(root)
    from compose_trial import builds, checked_start
    old, new = '4.0.1-0', '4.0.1'
    for version,tree in [(old,b'abc-previous'),(new,b'abc')]:
        chunk = b'let a="'+version.encode()+b'";jsxs("footer",{children:["Step UI",a&&` ${a} Build '+tree+b'`]})'
        assert kit.compiled_footer(chunk,version,tree)
        assert not kit.compiled_footer(chunk,version,tree+b'-other')
        assert not kit.compiled_footer(chunk,old if version==new else new,tree)
        if version==old:
            assert not kit.compiled_footer(chunk,version,b'abc')
    assert builds(True)==[('2','ui')]
    assert builds(False)==[('1','previous'),('2','ui')]
    reg = Mock()
    reg.get.return_value=b'wrong index'
    with patch('compose_trial.run',return_value=''), patch('compose_trial.compose') as compose:
        compose.return_value=json.dumps({'services':{'step-ui':{'image':'lab:'+new}}})
        refused(lambda: checked_start(reg,'lab:'+new,'sha256:'+'1'*64,None),'registry tag changed before startup')
        compose.assert_called_once_with('config','--format','json')
    maps = {}
    for folder,product,_ in kit.INSTALLERS:
        version = old if product=='previous' else new
        mapping = json.loads((root/folder/'images.json').read_text())
        assert (root/folder/'VERSION').read_text().strip()==mapping['compat']['version']==version
        maps[folder]=mapping
    a,b=maps['fixture'],maps['install']
    ordinary=runpy.run_path(str(ROOT/'scripts/switch-ui.py'))['compatible']
    assert ordinary(a,a) and not ordinary(a,b) and not ordinary(b,a)
    for folder in ('fixture','install'):
        check=runpy.run_path(str(root/folder/'scripts/switch-ui.py'))['compatible']
        assert check(a,b) and check(b,a) and check(a,a) and check(b,b)
        assert not check(a,maps['install-ca'])
        for key,value in [('arch','arm64'),('schema',399),('external',False),('other',1),
                          ('version',old),('version','4.0.1-dev.0'),('version','4.0.0')]:
            bad=dict(b,compat={**b['compat'],key:value})
            assert not check(a,bad), key


def accepted(root):
    kit, transfer = package(root)
    record = transfer.inventory(root, ARCH, "pending")
    delivered = {folder + "/images.json" for folder, _, _ in kit.INSTALLERS}
    if not delivered <= set(record["files"]):
        raise SystemExit("inventory missed a delivered installer")


def unknown(root):
    _, transfer = package(root)
    (root / "unexpected").write_text("synthetic\n")
    refused(lambda: transfer.inventory(root, ARCH, "pending"), "unexpected input paths")
    (root / "unexpected").unlink()
    (root / "unexpected").mkdir()
    refused(lambda: transfer.inventory(root, ARCH, "pending"), "unexpected input paths")


def missing(root):
    kit, transfer = package(root)
    for folder, _, _ in kit.INSTALLERS:
        copy = root.parent / ("without-" + folder)
        shutil.copytree(root, copy)
        shutil.rmtree(copy / folder)
        refused(lambda: transfer.inventory(copy, ARCH, "pending"), "unexpected input paths")


def record(root):
    _, transfer = package(root)
    command = [sys.executable, "-B", str(DIST / "transfer.py")]
    sealed = subprocess.run([*command, "seal", str(root), ARCH, "pending"], cwd=ROOT,
                            env=dict(os.environ, **ENV), capture_output=True, text=True)
    if sealed.returncode:
        raise SystemExit("seal failed " + sealed.stderr)
    verified = subprocess.run([*command, "verify", str(root), ARCH, "pending", sealed.stdout.strip()], cwd=ROOT,
                              env=dict(os.environ, **ENV), capture_output=True, text=True)
    if verified.returncode:
        raise SystemExit("verify failed " + verified.stderr)
    if json.loads((root / "transfer").read_text()) != transfer.inventory(root, ARCH, "pending"):
        raise SystemExit("transfer record changed between seal and verify")


DOC_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
DELIVERED = ("setup.sh", "setup.bat", "docker-compose.yml", "docker-compose.https.yml",
             "docker-compose.ca.yml",
             "scripts/preflight.py", "scripts/switch-ui.py", "scripts/configure.py",
             "scripts/init-tls.sh", "scripts/init-step-ca.sh", "scripts/check-return.py")
DELETE = re.compile(r"(?m)^\s*rm\s")
DELETE_KEY = re.compile(r"(?m)^\s*rm\s+[^\n]*root_ca_key")


def references_of(folder):
    """Resolve all local links, counting examples from the start and migration guides."""
    found = []
    for doc in sorted((folder / "docs").glob("*.md")):
        start = doc.name in ("online.md", "migration.md")
        for target in DOC_LINK.findall(doc.read_text()):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            name, _, anchor = target.partition("#")
            found.append((doc.parent, name or doc.name, anchor, start))
    for script in DELIVERED:
        path = folder / script
        if path.is_file():
            for name, anchor in re.findall(r"(docs/[A-Za-z0-9._-]+\.md)(?:#([a-z0-9-]+))?", path.read_text()):
                found.append((folder, name, anchor, False))
    return found


def anchors(path):
    content = path.read_text()
    found = set(re.findall(r'<a id="([^"]+)"', content))
    for line in content.splitlines():
        if line.startswith("#"):
            text = re.sub(r"[^\w\s-]", "", line.lstrip("#").strip().lower())
            found.add(re.sub(r"\s+", "-", text))
    return found


def references(root):
    """Every package carries the files its own instructions and scripts name."""
    kit, _ = package(root)
    from installer import source as installer_source
    for folder, _, ca in kit.INSTALLERS:
        delivered = root / folder
        manifest = json.loads((delivered / "files.json").read_text())["files"]
        for name in ("docs/online.md", "docs/operations.md"):
            instructions = delivered / name
            if not instructions.is_file():
                raise SystemExit(folder + " does not deliver " + name)
            if manifest.get(name) != hashlib.sha256(instructions.read_bytes()).hexdigest():
                raise SystemExit(folder + " authenticates a different " + name)
        if not ca and any((delivered / name).exists() for name in
                          ("docker-compose.ca.yml", "scripts/init-step-ca.sh", "scripts/issuer.json")):
            raise SystemExit(folder + " includes bundled CA files")
        operations = (delivered / "docs/operations.md").read_text()
        headings = re.findall(r"(?m)^## Root key escrow$", operations)
        legacy = operations.partition("# Legacy test kit only")[2]
        if len(headings) != 1 or "## Root key escrow\n" not in legacy or "`ca-root-key`" not in legacy:
            raise SystemExit(folder + " ambiguous legacy escrow link")
        examples = set()
        for base, name, anchor, start in references_of(delivered):
            target = base / name
            inside = target.is_file() and delivered.resolve() in target.resolve().parents
            if not inside:
                raise SystemExit(folder + " references a missing file " + name)
            rel = target.resolve().relative_to(delivered.resolve()).as_posix()
            if manifest.get(rel) != hashlib.sha256(target.read_bytes()).hexdigest():
                raise SystemExit(folder + " does not authenticate " + rel)
            if start and rel.startswith("compose."):
                original = rel.removesuffix(".md")
                examples.add(original)
                source = installer_source(original).read_text()
                example = target.read_text()
                if not ca and "smallstep/step-ca" in source:
                    if (delivered / original).exists() or not rel.endswith(".md"):
                        raise SystemExit(folder + " has runnable issuer material in " + rel)
                    if not example.endswith("```yaml\n" + source + "```\n"):
                        raise SystemExit(folder + " changed the reference " + rel)
                elif rel != original or example != source:
                    raise SystemExit(folder + " changed the linked example " + rel)
            if anchor and anchor not in anchors(target):
                raise SystemExit(folder + " references a missing section " + name + "#" + anchor)

        if examples != {"compose.yml", "compose.external.yml", "compose.existing.yml",
                        "compose.existing.https.yml", "compose.bundled-existing.yml",
                        "compose.bundled-existing.https.yml"}:
            raise SystemExit(folder + " incomplete Compose references")


def tampered(root):
    """Both the transfer and the installed verifier reject incomplete or edited files."""
    kit, transfer = package(root)
    check = [sys.executable, "-IB", "-c",
             "import runpy; runpy.run_path('scripts/preflight.py')['delivered_files']()"]
    for folder, _, ca in kit.INSTALLERS:
        delivered = root / folder
        subprocess.run(check, cwd=delivered, check=True)
        for name in ("docs/online.md", "compose.external.yml",
                     "compose.yml" if ca else "compose.yml.md"):
            path = delivered / name
            original = path.read_bytes()
            path.unlink()
            for missing in (True, False):
                if not missing:
                    path.write_bytes(original + b"changed")
                refused(lambda: transfer.inventory(root, ARCH, "pending"), "installer mismatch " + name)
                result = subprocess.run(check, cwd=delivered, capture_output=True, text=True)
                if result.returncode != 1 or result.stderr.strip() != "Delivered package file changed: " + name:
                    raise SystemExit(folder + " unexpected verification result for " + name)
            path.write_bytes(original)


def escrow(root):
    """The delivered migration removes the original only after offline proof."""
    kit, _ = package(root)
    for folder, _, _ in kit.INSTALLERS:
        delivered = root / folder
        instructions = delivered / "docs/operations.md"
        if not instructions.is_file():
            raise SystemExit(folder + " does not deliver docs/operations.md")
        section = instructions.read_text().split("# Legacy test kit only", 1)[1].split("## Root key escrow", 1)[1].split("\n## ", 1)[0]
        if "docker compose exec" in section or "/state:ro" not in section or "/escrow:ro" not in section:
            raise SystemExit("escrow verification still needs a running CA")
        # A pipe would report success even when a read fails.
        for line in section.splitlines():
            if "step crypto key public" in line and line.rstrip().endswith("|"):
                raise SystemExit("a key read is piped and masks its own failure")
        reads = section.count("step crypto key public")
        if section.count("test -s") < reads:
            raise SystemExit("not every key read is checked for a non-empty result")
        migration = section.split("**Older installations.**", 1)[1]
        blocks = re.findall(r"^[ \t]*```sh\n(.*?)^[ \t]*```", migration, re.S | re.M)
        verified = [index for index, block in enumerate(blocks)
                    if "/state:ro" in block and "/escrow:ro" in block and "cmp -s" in block]
        if not verified:
            raise SystemExit("migration has no offline read-only comparison of both keys")
        first = verified[0]
        if any(DELETE.search(block) for block in blocks[:first + 1]):
            raise SystemExit("migration deletes the original before the offline verification")
        if "ls -A /escrow" not in blocks[0]:
            raise SystemExit("migration does not require an empty destination volume")
        if "--out" not in blocks[0] or "change-pass" not in blocks[0]:
            raise SystemExit("migration does not write the escrow copy without a terminal")
        if not any("tar " in block and "step crypto key public" in block for block in blocks[:first]):
            raise SystemExit("migration removes without a verified separate backup")
        for name in ("/state/pki/secrets/root_ca_key", "/escrow/root_ca_key",
                     "/tmp/restored/root_ca_key", "/state/pki/certs/root_ca.crt"):
            if name not in blocks[first]:
                raise SystemExit("migration does not compare " + name)
        removal = [block for block in blocks if DELETE_KEY.search(block)]
        if len(removal) != 1 or blocks.index(removal[0]) != len(blocks) - 1:
            raise SystemExit("the original must be removed once, in the last step")
        if "cmp -s" not in removal[0] or "/escrow:ro" not in removal[0] or "/backup:ro" not in removal[0]:
            raise SystemExit("the removal is not guarded by the escrow and the verified backup")
        for name in ("docs/online.md", "docs/migration.md", "scripts/init-step-ca.sh"):
            path = delivered / name
            if path.is_file() and DELETE_KEY.search(path.read_text()):
                raise SystemExit(name + " repeats the unsafe removal order")


SCENARIOS = dict(versions=versions, accepted=accepted, unknown=unknown, missing=missing, record=record,
                 references=references, tampered=tampered, escrow=escrow)


class ContainerInspectionTests(unittest.TestCase):
    def setUp(self):
        with patch.object(sys, 'path', [str(DIST), *sys.path]):
            import resources
        self.resources = resources

    def test_runtime_fields_and_platform(self):
        image = 'sha256:'+'1'*64
        ref = 'local/ui@'+image
        network = 'container:anchor'
        fields = '{{json .Image}},{{json .Config.Image}},{{json .HostConfig.PortBindings}},{{json .HostConfig.NetworkMode}}'
        docker = Mock()
        def verify(row, manifest=None):
            docker.reset_mock()
            docker.return_value = json.dumps(row).encode()
            self.resources.verify_container(docker,'cid','step-ui',image,ref,network,manifest)
            suffix = ',{{json .ImageManifestDescriptor}}' if manifest is not None else ''
            docker.assert_called_once_with('container','inspect','--format','['+fields+suffix+']','cid')

        base = [image,ref,{},network]
        verify(base)  # Local images need no registry descriptor.
        for arch in ('amd64','arm64'):
            entry = dict(digest='sha256:'+'2'*64, mediaType='manifest', size=123,
                         platform=dict(os='linux',architecture=arch))
            verify([image,ref,None,network,entry],entry)
            verify(base+[entry],{'digest':entry['digest']})  # Pinned issuer.
            for idx,bad in enumerate(('other','other',{'80/tcp':[]},'bridge',dict(entry,platform={}))):
                row = base+[entry]
                row[idx] = bad
                with self.subTest(arch=arch,field=idx), self.assertRaises(ValueError):
                    verify(row,entry)
            for bad in (None, {}, dict(entry,digest='other')):
                with self.assertRaises(ValueError):
                    verify(base+[bad],{'digest':entry['digest']})
            for bad in (base,base+[entry,{}],{'Image':image}):
                with self.assertRaises(ValueError):
                    verify(bad,entry)

    def test_cleanup_inspects_only_id_and_owner(self):
        name = 's40'+'a'*20
        cid = 'b'*64
        with tempfile.TemporaryDirectory() as tmp, patch.object(self.resources,'home',Path(tmp)):
            intent = Path(tmp)/('owner-'+name)
            intent.touch()
            for ident,owner in [('other',name),(cid,'foreign'),(cid,name)]:
                removed = []
                def docker(*args):
                    if args[1]=='ls':
                        return cid if args[0]=='container' and not removed else ''
                    if args[0]=='rm':
                        removed.append(args)
                        return ''
                    self.assertEqual(args,('container','inspect','--format',
                        '[{{json .Id}},{{json (index .Config.Labels "s40.owner")}}]',cid))
                    return json.dumps([ident,owner])
                with patch.object(self.resources,'docker',docker):
                    if (ident,owner)==(cid,name):
                        self.resources.sweep(name)
                        self.assertEqual(removed,[('rm','-fv',cid)])
                        self.assertFalse(intent.exists())
                    else:
                        with self.assertRaises(ValueError):
                            self.resources.sweep(name)
                        self.assertFalse(removed)
                        self.assertTrue(intent.exists())


class TransferTests(unittest.TestCase):
    def test_lab_images_on_clean_and_populated_job_engines(self):
        python = 'python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7'
        go = 'golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e'
        with tempfile.TemporaryDirectory() as tmp:
            docker = Path(tmp)/'docker'
            docker.write_text("""#!/bin/sh
set -eu
test "$DOCKER_HOST" = unix:///job-only.sock
case "$1" in
    version) echo "$HOST_ARCH" ;;
    image)
        test "$2 $3 $4" = "inspect --platform linux/$HOST_ARCH"
        test -f "$7" || exit 1
        echo "linux/$HOST_ARCH" ;;
    pull)
        test "$2 $3" = "--platform linux/$HOST_ARCH"
        echo "$4" >> pulls
        test "$4" != "$DENY" || exit 2
        : > "$4" ;;
    *) exit 3 ;;
esac
""")
            docker.chmod(0o700)
            for host,modes,expected in [('amd64',['bundled-http'],[python]),
                                        ('arm64',['bundled-http','external-ml'],[python,go])]:
                job = Path(tmp)/host
                job.mkdir()
                def prepare(deny=''):
                    env = dict(ENV,HOME=tmp,PATH=tmp,HOST_ARCH=host,DENY=deny,DOCKER_HOST='unix:///job-only.sock')
                    return subprocess.run([sys.executable,'-B',str(DIST/'kit.py'),'lab-images',*modes],
                                          cwd=job,env=env,capture_output=True,text=True)
                self.assertNotEqual(prepare(python).returncode,0)
                self.assertEqual((job/'pulls').read_text().splitlines(),[python])
                for _ in range(2):
                    result = prepare()
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual((job/'pulls').read_text().splitlines(),[python,*expected])
                if go in expected:
                    (job/go).unlink()
                    self.assertNotEqual(prepare(go).returncode,0)

    def check(self, scenario):
        result = subprocess.run([sys.executable, "-IB", str(ROOT / "tests" / "test_transfer.py"), scenario],
                                cwd=ROOT, env=dict(os.environ, **ENV), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS " + scenario, result.stdout)

    def test_compiled_versions_and_local_switch(self):
        self.check('versions')

    def test_delivered_installers_pass_the_inventory(self):
        self.check("accepted")

    def test_unknown_path_is_rejected(self):
        self.check("unknown")

    def test_missing_installer_is_rejected(self):
        self.check("missing")

    def test_sealed_record_survives_verification(self):
        self.check("record")

    def test_every_package_carries_the_files_it_references(self):
        self.check("references")

    def test_missing_and_modified_guides_and_examples_are_rejected(self):
        self.check("tampered")

    def test_escrow_migration_removes_only_after_offline_verification(self):
        self.check("escrow")


if __name__ == "__main__":
    scenario = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "package"
        root.mkdir()
        SCENARIOS[scenario](root)
    print("PASS", scenario)
