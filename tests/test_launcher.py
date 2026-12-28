"""Check the native Bash entry point without contacting a Docker daemon."""

import json
import hashlib
import runpy
import sys
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT / "scripts/distribution/legacy"


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash on POSIX")
class LauncherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "project with spaces"
        self.root.mkdir()
        for name in ("setup.sh", "example.env"):
            shutil.copy2(LEGACY / name, self.root / name)
        (self.root / "scripts").mkdir()
        shutil.copy2(ROOT / "scripts/preflight.py", self.root / "scripts")
        self.log = self.root / "calls"
        docker = self.root / "docker"
        docker.write_text(
            "#!/usr/bin/env python3\nimport json, os, sys\n"
            "if '--environment' in sys.argv or '--quiet' in sys.argv: sys.exit()\n"
            "if '--no-consistency' in sys.argv: print(json.dumps({'name':'test','services':{'step-ui':{'volumes':[{'target':'/app/data','type':'bind','source':os.getenv('SOURCE','data')}],'environment':{'STEP_UI_PROJECT':'test','STEP_UI_TLS_MODE':os.getenv('TEST_MODE','off'),'STEP_UI_INSTALL':os.getenv('STEP_UI_INSTALL','new'),'DB_PATH':'/app/data/certs.db','CA_ROOT_FINGERPRINT':os.getenv('TEST_FP','ab'*32)}}}})); sys.exit()\n"
            "if '{{.Service}}' in sys.argv: print(os.environ.get('LIVE','')); sys.exit()\n"
            "if sys.argv[1]=='ps': sys.exit()\n"
            "if sys.argv[-1]=='doctor': sys.exit(int(bool(os.getenv('BAD_DATA'))))\n"
            "if sys.argv[-1]=='initialize':\n"
            " if os.getenv('FAIL_INIT'): sys.exit(1)\n"
            " open('data/certs.db','x').write('fixture'); sys.exit()\n"
            "if 'up' in sys.argv and os.getenv('FAIL_UP'):\n"
            " assert os.path.exists('.step-ui-inventory.pending') or os.path.exists('.step-ui-inventory')\n"
            " if os.getenv('FAIL_UP')=='late': open('data/certs.db','w').write('fixture')\n"
            " sys.exit(1)\n"
            "if 'up' in sys.argv: os.makedirs('data',exist_ok=True); open('data/certs.db','w').write('fixture')\n"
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

    def test_legacy_blocks_before_writes(self):
        for key in ("API_AUTH_TOKEN_FILE","NEXT_PUBLIC_API_AUTH_TOKEN","STEP_UI_API_PORT",
                    "API_URL","STEP_UI_FRONTEND_IMAGE","INTERNAL_BACKEND_URL","STEP_UI_BACKEND_IMAGE"):
            self.env[key]="private-marker"
            self.assertEqual(self.invoke(code=1), [])
            self.assertFalse((self.root/".env").exists())
            del self.env[key]
        self.env["LIVE"]="backend"
        self.assertEqual(self.invoke("down",code=1), [])

    def test_legacy_auto_never_selects_http_without_history(self):
        self.prepared()
        (self.root / ".env").touch()
        self.env["TEST_MODE"]="auto"
        for flag in ([],["--lan"],["--loopback"]):
            calls=self.invoke(*flag,"--no-build","up",code=1)
            self.assertFalse(any("up" in c or "stop" in c for c in calls))
            self.assertFalse((self.root/".step-ui-transport").exists())
        self.env["TEST_MODE"]="off"
        self.invoke("--no-build","up")
        saved=self.root/".step-ui-transport"
        record=json.loads(saved.read_text())
        self.assertEqual(record["mode"],"off")
        record["mode"]="step-ca"
        saved.write_text(json.dumps(record))
        self.invoke("--loopback","--no-build","up",code=1)

    def test_external_ca_requires_fingerprint_before_reservation(self):
        (self.root / ".env").touch()
        for blank in ("", "  "):
            self.env["TEST_FP"] = blank
            calls = self.invoke("--no-build", code=1)
            self.assertFalse(any("up" in call for call in calls))
            self.assertFalse(list(self.root.glob(".step-ui-inventory*")))
            self.assertFalse((self.root / "data").exists())
        self.invoke("down")
        self.env["TEST_FP"] = "cd" * 32
        self.invoke("--no-build","new")
        self.assertTrue((self.root / ".step-ui-inventory").is_file())
        self.invoke("down")
        self.env["TEST_FP"] = "ef" * 32
        self.assertEqual(self.invoke("--no-build", code=1), [])

    def test_restart_never_creates_missing_inventory(self):
        (self.root / ".env").touch()
        self.env["STEP_UI_INSTALL"] = "restart"
        self.assertEqual(self.invoke("--no-build", code=1), [["compose", "version"]])
        self.assertFalse((self.root / "data").exists())
        self.assertFalse(list(self.root.glob(".step-ui-inventory*")))

    def test_first_https_needs_full_start_before_switch(self):
        check = runpy.run_path(str(ROOT / 'scripts/preflight.py'))['tls_files']
        record = self.root / '.step-ui-transport'
        record.write_text(json.dumps(dict(project='test',mode='off')))
        check.__globals__['TLS_RECORD'] = record
        bind = '127.0.0.1:8443'
        volumes = [dict(type='bind', source=str(self.root / name), target='/'+name, read_only=True)
                   for name in ('supplied','managed')]
        ui = dict(environment=dict(STEP_UI_TLS_MODE='step-ca', STEP_UI_TLS_DIR='/managed',
                                   PORT='8443', STEP_UI_TLS_HOST='localhost', STEP_UI_PUBLISHED_HTTPS=bind),
                  volumes=volumes, user='1000:1000', image='test')
        init = dict(environment=dict(STEP_UI_TLS_MODE='step-ca', STEP_UI_HOST='localhost',
                                     STEP_UI_HTTPS_BIND=bind), volumes=volumes)
        model = dict(name='test', services={'step-ui':ui, 'init-tls':init})
        with self.assertRaisesRegex(SystemExit, 'full HTTPS start'):
            check(model,'switch',set())
        self.assertTrue(check(model,'reserve',set()))
        self.assertFalse((self.root / 'managed').exists())
        self.assertEqual(json.loads(record.read_text()),dict(project='test',mode='off'))

    def test_missing_inventory_allows_only_matching_diagnostics(self):
        (self.root / ".env").touch()
        self.invoke("--no-build","new")
        (self.root / "data/certs.db").unlink()
        for action in ("stop","status","logs"):
            self.assertEqual(len(self.invoke(action)), 1)
            self.env["SOURCE"] = "replacement"
            self.assertEqual(self.invoke(action,code=1), [])
            del self.env["SOURCE"]
        for action in ("up","admin","down"):
            self.assertEqual(self.invoke(action,code=1), [])
        self.assertFalse((self.root / "data/certs.db").exists())

    def test_down_does_not_forget_inventory(self):
        (self.root / ".env").touch()
        self.invoke("--no-build","new")
        self.invoke("down")
        self.env["SOURCE"] = "replacement"
        self.assertEqual(self.invoke("--no-build", code=1), [])
        self.assertFalse((self.root / "replacement").exists())
        del self.env["SOURCE"]
        (self.root / "data/certs.db").unlink()
        self.assertEqual(self.invoke("--no-build", code=1), [])

    def test_interrupted_initialization_cannot_resume(self):
        (self.root / ".env").touch()
        self.env["FAIL_INIT"] = "1"
        self.invoke("--no-build", "new", code=1)
        del self.env["FAIL_INIT"]
        for action in ("up", "new"):
            self.invoke("--no-build", action, code=1)
            self.assertTrue((self.root / ".step-ui-inventory.pending").exists())
            self.assertFalse((self.root / "data/certs.db").exists())

    def prepared(self):
        (self.root / "data").mkdir()
        (self.root / "data/certs.db").write_bytes(b"fixture")

    def test_failed_doctor_precedes_reservation_and_retirement(self):
        self.prepared()
        (self.root / ".env").touch()
        self.env["BAD_DATA"]="1"
        self.assertEqual(self.invoke("--no-build",code=1), [["compose","version"]])
        self.assertFalse(list(self.root.glob(".step-ui-inventory*")))

    def test_prepared_database_bound_before_up(self):
        (self.root / ".env").touch()
        (self.root / "data").mkdir()
        (self.root / "data/certs.db").write_bytes(b"fixture")
        self.env["FAIL_UP"] = "early"
        self.invoke("--no-build", code=1)
        self.assertTrue((self.root / ".step-ui-inventory").exists())

    def test_schema_switch_refused_before_compose(self):
        for old,new in ((1,400),(400,1)):
            data=json.dumps(dict(images={},compat=dict(schema=new))).encode()
            (self.root/"target").write_bytes(data)
            script="""import runpy,sys
m=runpy.run_path(sys.argv[1])
p=m["preflight"]
p.original_mapping=lambda:dict(images={},compat=dict(schema=int(sys.argv[2])))
p.PACKAGED={}
m["switch"]("target",sys.argv[3])
"""
            result=subprocess.run([sys.executable,"-IB","-c",script,str(ROOT/"scripts/switch-ui.py"),
                                   str(old),hashlib.sha256(data).hexdigest()],cwd=self.root,env=self.env,capture_output=True)
            self.assertEqual(result.returncode,1)
            self.assertIn(b"Incompatible issuer or inventory",result.stderr)
            self.assertFalse(self.log.exists())

    def test_windows_tty_selection(self):
        script = (LEGACY / "setup.bat").read_text()
        probe, = (line for line in script.splitlines() if "IsOutputRedirected" in line)
        self.assertNotIn(">", probe)
        self.assertIn('if errorlevel 1 set "tty=-T"', script)
        self.assertIn("exec %tty% step-ui ./main setup", script)
        self.assertIn('if "%action%"=="new" set "wizard_flags=%wizard_flags% --new"',script)
        self.assertNotIn("copy example.env",script)
        self.assertLess(script.index("call :preflight reserve"), script.index("call :compose up"))
        self.assertIn("if errorlevel 1 (\n    call :preflight reconcile\n    exit /b 1", script)

    def test_up_in_all_modes(self):
        self.prepared()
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
                    [*prefix, "up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "120"],
                    [*prefix, "exec", "-T", "step-ui", "./main", "setup"],
                ])

    def test_first_start_and_bad_options(self):
        self.assertEqual(self.invoke(code=1), [["compose", "version"]])
        self.assertFalse((self.root / ".env").exists())
        (self.root / ".env").touch()
        self.prepared()
        self.assertIn("up", self.invoke("--https")[-2])
        for args in [["--bad"], ["--override"], ["down", "up"], ["--no-build", "down"]]:
            self.assertEqual(self.invoke(*args, code=2), [])

    def test_site_override_and_prebuilt_images(self):
        self.prepared()
        (self.root / ".env").touch()
        site = str(self.root / "private CA.yml")
        args = ["compose", "-f", "docker-compose.yml", "-f", "docker-compose.ca.yml", "-f", site]
        self.assertEqual(self.invoke("--override", site, "--with-ca", "--no-build")[-1],
                         [*args, "up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "120"])
        self.assertEqual(self.invoke("down", "--with-ca", "--override", site),
                         [[*args, "down"]])

    def test_guided_run_and_lan_flag(self):
        self.prepared()
        self.assertEqual(self.invoke("--lan", "--loopback", code=2), [])
        (self.root/"scripts/configure.py").write_text(
            "import sys\nassert sys.argv[1:] == ['--with-ca','--https','--lan']\n")
        calls = self.invoke("--lan", "--https", "--with-ca", "configure")
        self.assertIn("--wait", calls[-2])
        self.assertIn("-T", calls[-1])
        self.assertEqual(self.invoke("--lan", "--https", "--with-ca", "status"),
                         [["compose", "-f", "docker-compose.yml", "-f", "docker-compose.https.yml",
                           "-f", "docker-compose.ca.yml", "ps", "-a"]])

    def test_explicit_interface_and_https_flags_are_independent(self):
        for interface in ("--lan", "--loopback"):
            for https in (False, True):
                with self.subTest(interface=interface, https=https):
                    flags = [interface] + (["--https"] if https else [])
                    command = ["compose", "-f", "docker-compose.yml"] if https else ["compose"]
                    if https:
                        command.extend(["-f", "docker-compose.https.yml"])
                    self.assertEqual(self.invoke(*flags, "status"), [[*command, "ps", "-a"]])

    def test_http_start_retires_only_the_deselected_optional_services(self):
        self.prepared()
        (self.root / ".env").touch()
        self.env["SELECTED_SERVICES"] = "backend\nfrontend\ninit-ca\nstep-ca"
        self.env["PROJECT_CONTAINERS"] = (
            "one caddy\ntwo init-tls\nthree step-ca\nfour init-ca\nfive custom-service\nsix backend"
        )
        calls = self.invoke("--with-ca", "--no-build")
        self.assertEqual(calls[-4:-2], [["stop", "one", "two"], ["rm", "one", "two"]])

    def test_raw_compose_after_mode_selection(self):
        site = str(self.root / "private CA.yml")
        args = ["compose", "-f", "docker-compose.yml", "-f", "docker-compose.https.yml"]
        self.assertEqual(self.invoke("--https", "--", "-f", site, "config"),
                         [[*args, "-f", site, "config"]])
        self.assertEqual(self.invoke("--https", "up", "--", "config", code=2), [])

    def test_separator_only_allows_diagnostics(self):
        for command in ("up","create","start","restart","run","exec","watch","down","rm","scale","cp","build","--"):
            for options in ([],["--profile","fixture"],["-p","example","--env-file","other"]):
                self.assertEqual(self.invoke("--",*options,command,code=2),[])
        for command in ("config","version","logs","ps","images","top"):
            self.assertEqual(self.invoke("--",command),[["compose",command]])
        script=(LEGACY/"setup.bat").read_text()
        parser=script[script.index(":parse"):script.index(":next")]
        self.assertIn("goto invalid",parser)
        self.assertNotIn('=="--"',parser)

    def test_operator_actions_select_the_same_services(self):
        prefix = ["compose", "-f", "docker-compose.yml", "-f", "docker-compose.https.yml",
                  "-f", "docker-compose.ca.yml"]
        for action, expected in {
            "status": ["ps", "-a"],
            "logs": ["logs", "--tail=100"],
            "pull": ["pull"],
            "stop": ["stop"],
            "admin": ["exec", "step-ui", "./main", "admin", "create"],
            "fingerprint": ["exec", "-T", "step-ui", "./main", "fingerprint"],
            "test-issuance": ["exec", "-T", "step-ui", "./main", "test-issuance"],
        }.items():
            with self.subTest(action=action):
                self.assertEqual(self.invoke("--with-ca", action, "--https"), [[*prefix, *expected]])


if __name__ == "__main__":
    unittest.main()
