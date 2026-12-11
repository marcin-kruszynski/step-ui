"""Check the native Bash entry point without contacting a Docker daemon."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash on POSIX")
class LauncherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "project with spaces"
        self.root.mkdir()
        for name in ("setup.sh", "example.env"):
            shutil.copy2(ROOT / name, self.root / name)
        self.log = self.root / "calls"
        docker = self.root / "docker"
        docker.write_text(
            "#!/usr/bin/env python3\nimport json, os, sys\n"
            "with open(os.environ['CALL_LOG'], 'a') as f: "
            "f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[1:][-2:] == ['config', '--services']: "
            "print(os.environ.get('SELECTED_SERVICES', ''))\n"
            "if 'ps' in sys.argv and '--orphans' in sys.argv: "
            "print(os.environ.get('PROJECT_CONTAINERS', ''))\n"
        )
        docker.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}", "CALL_LOG": str(self.log)}
        self.env.pop("CA_URL", None)
        self.env.pop("COMPOSE_ENV_FILES", None)

    def invoke(self, *args, code=0):
        self.log.write_text("")
        result = subprocess.run(
            [str(self.root / "setup.sh"), *args], env=self.env, cwd=self.root.parent,
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_up_in_all_modes(self):
        (self.root / ".env").touch()
        tls = self.root / "tls"
        tls.mkdir()
        for name in ("cert.pem", "privkey.pem"):
            (tls / name).write_text("fixture")
        for flags, files in [
            ([], []),
            (["--https"], ["docker-compose.https.yml"]),
            (["--with-ca"], ["docker-compose.ca.yml"]),
            (["--with-ca", "--https"], ["docker-compose.https.yml", "docker-compose.ca.yml"]),
        ]:
            with self.subTest(flags=flags):
                prefix = ["compose"]
                if files:
                    for name in ["docker-compose.yml", *files]:
                        prefix.extend(["-f", name])
                self.assertEqual(self.invoke(*flags), [
                    ["compose", "version"],
                    [*prefix, "config", "--services"],
                    [*prefix, "ps", "-a", "--orphans", "--no-trunc", "--format", "{{.ID}} {{.Service}}"],
                    [*prefix, "up", "-d", "--build"],
                    [*prefix, "exec", "backend", "./main", "setup"],
                ])

    def test_first_start_and_bad_options(self):
        self.assertEqual(self.invoke(), [["compose", "version"]])
        self.assertEqual((self.root / ".env").read_bytes(), (self.root / "example.env").read_bytes())
        self.assertIn("up", self.invoke("--https")[-2])
        for args in [["--bad"], ["--override"], ["down", "up"], ["--no-build", "down"]]:
            self.assertEqual(self.invoke(*args, code=2), [])

    def test_site_override_and_prebuilt_images(self):
        (self.root / ".env").touch()
        site = str(self.root / "private CA.yml")
        args = ["compose", "-f", "docker-compose.yml", "-f", "docker-compose.ca.yml", "-f", site]
        self.assertEqual(self.invoke("--override", site, "--with-ca", "--no-build")[-1],
                         [*args, "up", "-d", "--no-build", "--pull", "never"])
        self.assertEqual(self.invoke("down", "--with-ca", "--override", site),
                         [[*args, "down"]])

    def test_guided_run_and_lan_flag(self):
        self.assertEqual(self.invoke("--lan", "--loopback", code=2), [])
        calls = self.invoke("--lan", "--https", "--with-ca", "configure")
        self.assertEqual(calls[0][:2], ["run", "--rm"])
        self.assertEqual(calls[0][-4:], ["scripts/configure.py", "--with-ca", "--https", "--lan"])
        self.assertEqual(calls[-2:], [
            ["compose", "up", "-d", "--build"], ["compose", "exec", "backend", "./main", "setup"],
        ])
        self.assertEqual(self.invoke("--lan", "--https", "--with-ca", "status"),
                         [["compose", "-f", "docker-compose.yml", "-f", "docker-compose.https.yml",
                           "-f", "docker-compose.ca.yml", "ps", "-a"]])

    def test_explicit_interface_and_https_flags_are_independent(self):
        for interface in ("--lan", "--loopback"):
            for https in (False, True):
                with self.subTest(interface=interface, https=https):
                    flags = [interface] + (["--https"] if https else [])
                    command = ["compose", "-f", "docker-compose.yml"]
                    if https:
                        command.extend(["-f", "docker-compose.https.yml"])
                    self.assertEqual(self.invoke(*flags, "status"), [[*command, "ps", "-a"]])

    def test_http_start_retires_only_the_deselected_optional_services(self):
        (self.root / ".env").touch()
        self.env["SELECTED_SERVICES"] = "backend\nfrontend\ninit-ca\nstep-ca"
        self.env["PROJECT_CONTAINERS"] = (
            "one caddy\ntwo init-tls\nthree step-ca\nfour init-ca\nfive custom-service\nsix backend"
        )
        calls = self.invoke("--with-ca", "--no-build")
        self.assertEqual(calls[-3:-1], [["stop", "one", "two"], ["rm", "one", "two"]])

    def test_raw_compose_after_mode_selection(self):
        site = str(self.root / "private CA.yml")
        args = ["compose", "-f", "docker-compose.yml", "-f", "docker-compose.https.yml"]
        self.assertEqual(self.invoke("--https", "--", "-f", site, "config"),
                         [[*args, "-f", site, "config"]])
        self.assertEqual(self.invoke("--https", "up", "--", "config", code=2), [])

    def test_operator_actions_select_the_same_services(self):
        prefix = ["compose", "-f", "docker-compose.yml", "-f", "docker-compose.https.yml",
                  "-f", "docker-compose.ca.yml"]
        for action, expected in {
            "status": ["ps", "-a"],
            "logs": ["logs", "--tail=100"],
            "pull": ["pull"],
            "stop": ["stop"],
            "admin": ["exec", "backend", "./main", "admin", "create"],
            "fingerprint": ["exec", "-T", "backend", "./main", "fingerprint"],
            "test-issuance": ["exec", "-T", "backend", "./main", "test-issuance"],
        }.items():
            with self.subTest(action=action):
                self.assertEqual(self.invoke("--with-ca", action, "--https"), [[*prefix, *expected]])


if __name__ == "__main__":
    unittest.main()
