"""Check the platform handoff inventory against the installers the kit delivers."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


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


SCENARIOS = dict(accepted=accepted, unknown=unknown, missing=missing, record=record)


class TransferTests(unittest.TestCase):
    def check(self, scenario):
        result = subprocess.run([sys.executable, "-IB", str(ROOT / "tests" / "test_transfer.py"), scenario],
                                cwd=ROOT, env=dict(os.environ, **ENV), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS " + scenario, result.stdout)

    def test_delivered_installers_pass_the_inventory(self):
        self.check("accepted")

    def test_unknown_path_is_rejected(self):
        self.check("unknown")

    def test_missing_installer_is_rejected(self):
        self.check("missing")

    def test_sealed_record_survives_verification(self):
        self.check("record")


if __name__ == "__main__":
    scenario = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "package"
        root.mkdir()
        SCENARIOS[scenario](root)
    print("PASS", scenario)
