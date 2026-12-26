"""The packaged preflight must keep stdout free for the tools that read it."""

import contextlib
import importlib.util
import io
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class PreflightOutputTests(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("packaged_preflight", ROOT / "scripts/preflight.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_issuer_reports_the_ca_origin_on_stderr(self):
        preflight = self.load()
        lock = json.loads((ROOT / "scripts/issuer.json").read_text())
        arch = "amd64"
        ref = "smallstep/step-ca@" + lock[arch]["manifest"]
        services = {"step-ca": {"image": ref, "platform": "linux/" + arch}, "init-ca": {"image": ref}}
        image = {"Architecture": arch, "RootFS": {"Layers": lock[arch]["layers"]}}

        class Docker:
            @staticmethod
            def check_output(command, **kwargs):
                return "x86_64" if "version" in command else json.dumps([image])

        original = preflight.subprocess
        verified = preflight.verified_id
        preflight.subprocess = Docker
        preflight.verified_id = lambda *args, **kwargs: "sha256:" + "0" * 64
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                preflight.issuer(services)
        finally:
            preflight.subprocess = original
            preflight.verified_id = verified
        self.assertEqual(out.getvalue(), "")
        self.assertIn("Local CA: official smallstep/step-ca 0.31.0 from Docker Hub", err.getvalue())


if __name__ == "__main__":
    unittest.main()
