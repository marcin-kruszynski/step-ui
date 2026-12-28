import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT / "scripts/distribution/legacy"
spec = importlib.util.spec_from_file_location("configure", ROOT / "scripts/configure.py")
wizard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wizard)


class WizardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "example.env").write_bytes((LEGACY / "example.env").read_bytes())
        self.path = self.root / ".env"

    def run_wizard(self, answers, passwords=(), **flags):
        opts = SimpleNamespace(
            **({"with_ca": False, "https": False, "lan": False, "loopback": False, "override": None} | flags)
        )
        output = io.StringIO()
        with (
            patch("builtins.input", side_effect=answers),
            patch.object(wizard.getpass, "getpass", side_effect=passwords),
            contextlib.redirect_stdout(output),
        ):
            saved = wizard.configure(self.root, opts)
        return saved, output.getvalue()

    def test_implicit_override_and_saved_order(self):
        (self.root/'compose.yml').touch()
        (self.root/'docker-compose.override.yml').touch()
        answers = ['n','n','n','3005','https://ca.example:9000','ab'*32,'test-ui','']
        self.assertTrue(self.run_wizard(answers,['example','example'])[0])
        self.assertIn('COMPOSE_FILE=docker-compose.yml|docker-compose.override.yml',self.path.read_text())
        self.path.write_text('COMPOSE_FILE=docker-compose.yml:private.yml:second.yml\n')
        self.assertTrue(self.run_wizard(answers,['example','example'])[0])
        self.assertIn('COMPOSE_FILE=docker-compose.yml:private.yml:second.yml',self.path.read_text())
        self.assertNotIn('docker-compose.override.yml',self.path.read_text())

    def test_new_requires_explicit_consent(self):
        ok, text = self.run_wizard([""],new=True)
        self.assertFalse(ok)
        self.assertIn("doctor and migrate",text)
        self.assertFalse(self.path.exists())
        self.path.write_text("existing")
        with self.assertRaises(ValueError):
            self.run_wizard(["NEW"],new=True)
        self.assertEqual(self.path.read_text(),"existing")

    def test_existing_requires_configuration_and_validation(self):
        with self.assertRaisesRegex(ValueError,"Restore"):
            self.run_wizard([],validate=True)
        self.path.write_text("OTHER=fixture\n")
        with patch("subprocess.call",return_value=1) as launch:
            with self.assertRaisesRegex(ValueError,"preserved"):
                wizard.save(self.path,self.path.read_text(),"",{"NEW":"test"},validate=True)
            self.assertIn("start",launch.call_args.args[0])
        self.assertEqual(self.path.read_text(),"OTHER=fixture\n")

    def config(self, *files):
        args = ["docker", "compose", "--env-file", str(self.path)]
        for file in files:
            args.extend(["-f", str(LEGACY / file)])
        return json.loads(subprocess.check_output([*args, "config", "--format", "json"], text=True))

    def test_external_secret_survives_compose_and_blank_password_edit(self):
        password = """s# $WORD \\ " ' ends\\"""
        fp = "AB:" * 31 + "AB"
        self.path.write_text("OTHER='a\nSTEP_UI_PORT=123\nb'\n# Keep me\n")
        answers = [
            "n",
            "n",
            "n",
            "3005",
            "https://ca.example:9000",
            fp,
            "test-ui",
            "",
        ]
        ok, out = self.run_wizard(answers, [password, password])
        self.assertTrue(ok)
        self.assertNotIn(password, out)
        resolved = subprocess.check_output(
            [
                "docker",
                "compose",
                "--env-file",
                str(self.path),
                "-f",
                str(LEGACY / wizard.BASE),
                "config",
                "--environment",
            ],
            text=True,
        )
        self.assertIn("PROVISIONER_PASSWORD=" + password, resolved.splitlines())
        self.assertIn("OTHER='a\nSTEP_UI_PORT=123\nb'\n# Keep me\n", self.path.read_text())
        ok, out = self.run_wizard([""] * 9, [""])
        self.assertTrue(ok)
        self.assertNotIn(password, out)
        env = self.config(wizard.BASE)["services"]["step-ui"]["environment"]
        self.assertEqual(env["PROVISIONER_PASSWORD"].replace("$$", "$"), password)
        self.assertEqual(env["CA_ROOT_FINGERPRINT"], "ab" * 32)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_saved_lan_and_back_to_loopback(self):
        self.path.write_text(
            "STEP_UI_HTTPS_PORT=9443\nSTEP_UI_HTTPS_BIND=127.0.0.1:${STEP_UI_HTTPS_PORT}\n"
        )
        ok, _ = self.run_wizard(["y", "y", "y", "127.0.0.1", "10.9.8.7", "", "step-ca", "y", "", "", "90", ""])
        self.assertTrue(ok)
        conf = self.config(wizard.BASE, wizard.HTTPS, wizard.CA)["services"]
        self.assertEqual(conf["step-ui"]["ports"][0]["host_ip"], "0.0.0.0")
        self.assertEqual(conf["step-ui"]["ports"][0]["published"], "9443")
        self.assertEqual(conf["step-ui"]["environment"]["CA_PUBLIC_URL"], "https://10.9.8.7:9000")
        self.assertIn(
            "COMPOSE_FILE=docker-compose.yml|docker-compose.https.yml|docker-compose.ca.yml",
            self.path.read_text(),
        )
        ok, _ = self.run_wizard(["", "n", "n", "", "", "", "", "", ""])
        self.assertTrue(ok)
        conf = self.config(wizard.BASE, wizard.CA)["services"]
        self.assertEqual(conf["step-ca"]["ports"][0]["host_ip"], "127.0.0.1")
        self.assertEqual(conf["step-ui"]["ports"][0]["host_ip"], "127.0.0.1")

    def test_new_lan_wizard_only_shares_the_ui_by_default(self):
        ok, _ = self.run_wizard(
            ["", "", "", "ui.example.test", "", "step-ca", "", "", "", "", ""], with_ca=True, lan=True, https=True
        )
        self.assertTrue(ok)
        conf = self.config(wizard.BASE, wizard.HTTPS, wizard.CA)["services"]
        self.assertEqual(conf["step-ui"]["ports"][0]["host_ip"], "0.0.0.0")
        self.assertEqual(conf["step-ca"]["ports"][0]["host_ip"], "127.0.0.1")

    def test_existing_public_https_override_keeps_local_ca_private(self):
        self.path.write_text(
            "COMPOSE_PATH_SEPARATOR=|\nCOMPOSE_FILE=docker-compose.yml|docker-compose.https.yml|docker-compose.ca.yml\n"
            "STEP_UI_HOST=ui.example.test\nSTEP_UI_HTTPS_BIND=0.0.0.0:8443\n"
        )
        self.assertTrue(self.run_wizard([""] * 5 + ["step-ca"] + [""] * 6)[0])
        conf = self.config(wizard.BASE, wizard.HTTPS, wizard.CA)["services"]
        self.assertEqual(conf["step-ui"]["ports"][0]["published"], "8443")
        self.assertEqual(conf["step-ca"]["ports"][0]["host_ip"], "127.0.0.1")

    def test_cancel_or_concurrent_edit_keeps_original(self):
        original = "KEEP=value\n"
        self.path.write_text(original)
        self.assertFalse(self.run_wizard(["y", "n", "n", "", "", "", "", "n"])[0])
        self.assertEqual(self.path.read_text(), original)
        with self.assertRaisesRegex(ValueError, "changed"):
            wizard.save(self.path, "previous", "", {"NEW": "abc"})
        self.assertEqual(self.path.read_text(), original)

    def test_wizard_can_save_lan_http_without_native_tls(self):
        self.path.write_text(
            "COMPOSE_PATH_SEPARATOR=|\nCOMPOSE_FILE=docker-compose.yml|docker-compose.https.yml|docker-compose.ca.yml\n"
            "STEP_UI_HOST=ui.example.test\nSTEP_UI_BIND_ADDRESS=0.0.0.0\n"
        )
        ok, output = self.run_wizard(["", "", "n"] + [""] * 8, lan=True)
        self.assertTrue(ok)
        self.assertIn("UI http://ui.example.test:3000", output)
        self.assertNotIn(wizard.HTTPS, self.path.read_text())
        services = self.config(wizard.BASE, wizard.CA)["services"]
        self.assertEqual(services["step-ui"]["ports"][0]["host_ip"], "0.0.0.0")
        self.assertEqual(services["step-ui"]["environment"]["STEP_UI_ORIGIN"], "http://ui.example.test:3000")
        self.assertNotIn("API_URL", services["step-ui"]["environment"])

    def test_auto_after_lost_supplied_files_requires_explicit_choice(self):
        (self.root/".step-ui-transport").write_text('{"mode":"files","last":"files"}')
        ok, output = self.run_wizard(["y","n","y","","","auto","step-ca","","","",""])
        self.assertTrue(ok)
        self.assertIn("Provide both TLS files",output)
        self.assertIn("STEP_UI_TLS_MODE=step-ca",self.path.read_text())

    def test_auto_rejects_an_incomplete_manual_pair(self):
        tls = self.root / "tls"
        tls.mkdir()
        (tls / "cert.pem").symlink_to("missing.crt")
        ok, output = self.run_wizard(["y", "n", "y", "", "", "", "step-ca", "", "", "", ""])
        self.assertTrue(ok)
        self.assertIn("Provide both TLS files", output)
        self.assertIn("STEP_UI_TLS_MODE=step-ca", self.path.read_text())


if __name__ == "__main__":
    unittest.main()
