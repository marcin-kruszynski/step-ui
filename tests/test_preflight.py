"""The packaged preflight must keep stdout free for the tools that read it."""

import contextlib
import importlib.util
import io
import json
import unittest
from unittest.mock import Mock
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class PreflightOutputTests(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("packaged_preflight", ROOT / "scripts/preflight.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_online_pull_validates_all_services_before_docker_pull(self):
        check = self.load()
        ref = 'ghcr.io/marcin-kruszynski/step-ui@sha256:'+'1'*64
        lock = json.loads((ROOT/'scripts/issuer.json').read_text())
        issuer = 'smallstep/step-ca:0.31.0@'+lock['index']
        check.PACKAGED = {'ui':[ref,'sha256:'+'2'*64]}
        check.original_mapping = lambda: {'compat':{'arch':'amd64'}}
        check.subprocess = Mock()
        check.subprocess.check_output.return_value = 'amd64'
        check.verified_images = Mock()
        services = {role:{'image':ref} for role in ('step-ui','init-tls')}
        check.fetch(services,None)
        check.subprocess.run.assert_called_once_with(['docker','pull','--platform','linux/amd64',ref],check=True)
        check.verified_images.assert_called_once_with(services)
        services.update({'init-data':{'image':ref},'step-ca':{'image':issuer},'init-ca':{'image':issuer}})
        for role in services:
            for replacement in ({'image':'other:latest'},{'build':{}},{'platform':'linux/arm64'}):
                check.subprocess.run.reset_mock()
                with self.assertRaises(SystemExit):
                    check.fetch(dict(services,**{role:services[role]|replacement}),None)
                check.subprocess.run.assert_not_called()
        check.fetch(services,None)
        self.assertEqual([c.args[0][-1] for c in check.subprocess.run.call_args_list],[ref,issuer])

    def test_emulated_online_lab_requires_matching_platform_and_both_pins(self):
        check = self.load()
        lock = json.loads((ROOT/'scripts/issuer.json').read_text())
        ui = '127.0.0.1:5000/ui@sha256:'+'1'*64
        ca = 'smallstep/step-ca:0.31.0@'+lock['index']
        check.PACKAGED = {'ui':[ui,'sha256:'+'2'*64]}
        check.subprocess = Mock()
        for arch,host in [('amd64','arm64'),('arm64','amd64')]:
            check.original_mapping = lambda: {'compat':{'arch':arch}}
            check.subprocess.check_output.return_value = host
            services = {role:dict(platform='linux/'+arch,image=ref) for role,ref in
                        [('step-ui',ui),('init-data',ui),('init-ca',ca),('step-ca',ca)]}
            self.assertEqual(check.packaged_refs(services),{ui:arch,ca:arch})
            for role in services:
                for bad in (dict(image=services[role]['image']),
                            dict(image='smallstep/step-ca@'+lock[host]['manifest'],platform='linux/'+arch)):
                    with self.assertRaises(SystemExit):
                        check.packaged_refs(services|{role:bad})
        check.subprocess.run.assert_not_called()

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
