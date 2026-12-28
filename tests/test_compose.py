"""Validate the rendered local and HTTPS Compose configurations."""

import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT / "scripts/distribution/legacy"
RETIRED = {"API_AUTH_TOKEN", "API_AUTH_TOKEN_FILE", "NEXT_PUBLIC_API_AUTH_TOKEN", "NEXT_PUBLIC_API_AUTH_TOKEN_FILE"}


def render(*overlays, via_setup=False, **settings):
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("COMPOSE_", "STEP_UI_", "BUNDLED_CA_"))
        and key not in RETIRED and key not in {"API_URL", "NEXT_PUBLIC_API_URL", "CORS_ALLOWED_ORIGIN"}
    }
    env.update(settings)
    command = ([str(LEGACY / "setup.sh"), "--https", "--"] if via_setup else
               ["docker", "compose", "-f", "docker-compose.yml"])
    command.extend(["-p", "step-ui-config-test", "--env-file", str(LEGACY / "example.env")])
    for overlay in overlays:
        command.extend(["-f", overlay])
    output = subprocess.check_output(
        [*command, "config", "--format", "json"],
        cwd=ROOT.parent if via_setup else LEGACY, env=env, text=True, stderr=subprocess.PIPE,
    )
    return json.loads(output)


class ComposeTests(unittest.TestCase):
    def test_default_and_legacy_selection(self):
        def config(*cmd, cwd=ROOT):
            return json.loads(subprocess.check_output([*cmd,'config','--format','json'],
                              cwd=cwd,env=dict(PATH=os.environ['PATH'],HOME=os.environ['HOME'],
                              COMPOSE_PROJECT_NAME='isolated-config')))['services']
        default = config('docker','compose')
        self.assertEqual(set(default),{'init-ca','step-ca','step-ui'})
        pin = json.loads((ROOT/'scripts/issuer.json').read_text())['index']
        for service in ('init-ca','step-ca'):
            self.assertEqual(default[service]['image'],'smallstep/step-ca:0.31.0@'+pin)
        self.assertFalse(any('build' in item for item in default.values()))
        self.assertEqual(default['step-ui']['image'],'ghcr.io/marcin-kruszynski/step-ui:4.0.1')
        self.assertEqual(list(ROOT.glob('*compose*.yml')), [ROOT/'compose.yml'])
        for service in ('step-ui','step-ca'):
            port, = default[service]['ports']
            self.assertEqual(port['host_ip'], '127.0.0.1')
        self.assertEqual(default['init-ca']['network_mode'], 'none')
        self.assertEqual(config('bash','setup.sh','--',cwd=LEGACY),
                         config('docker','compose','-f','docker-compose.yml',cwd=LEGACY))

    def test_legacy_overrides_and_explicit_models(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'scripts').mkdir()
            for name in ('setup.sh','docker-compose.yml'):
                shutil.copyfile(LEGACY/name,root/name)
            shutil.copyfile(ROOT/'scripts/preflight.py',root/'scripts/preflight.py')
            shutil.copyfile(ROOT/'samples/compose.external.yml',root/'compose.external.yml')
            env=dict(PATH=os.environ['PATH'],HOME=os.environ['HOME'],COMPOSE_PROJECT_NAME='fixture',
                     CA_URL='https://issuer.invalid:9000',CA_ROOT_FINGERPRINT='1'*64,PROVISIONER_NAME='test')
            def model(*args, launcher=False):
                cmd=['bash','setup.sh','--'] if launcher else ['docker','compose']
                return json.loads(subprocess.check_output([*cmd,*args,'config','--format','json'],
                                  cwd=root,env=env,stderr=subprocess.PIPE))
            names=('compose.override.yml','compose.override.yaml','docker-compose.override.yml',
                   'docker-compose.override.yaml')
            for n,name in enumerate(names):
                (root/name).write_text('services:\n  step-ui:\n    extra_hosts: ["issuer.invalid:192.0.2.'+
                                       str(n+1)+'"]\n    volumes: ["./vault:/app/data"]\n')
            for name in names:
                expected=model()
                shutil.copyfile(ROOT/'compose.yml',root/'compose.yml')
                self.assertEqual(expected,model(launcher=True))
                self.assertEqual(expected,model('-f','docker-compose.yml','-f',name))
                # Exercise the selection used by switch-ui before it appends its stdin overlay.
                probe = '''import os,sys
sys.path.insert(0,'scripts')
import preflight
files = preflight.legacy_default()
os.environ.update(COMPOSE_PATH_SEPARATOR='|',COMPOSE_FILE='|'.join(files))
os.execvp('docker',['docker','compose','config','--format','json'])
'''
                switched = subprocess.check_output([sys.executable,'-IB','-c',probe],cwd=root,env=env)
                self.assertEqual(expected,json.loads(switched))
                (root/'compose.yml').unlink()
                (root/name).unlink()
            shutil.copyfile(ROOT/'compose.yml',root/'compose.yml')
            (root/names[0]).write_text('services: {step-ui: {environment: {EXTRA: wrong}}}')
            (root/'site.yml').write_text('services: {step-ui: {environment: {SITE: test}}}')
            for args in (('-f','compose.external.yml'),('--file','compose.external.yml'),
                         ('-f','compose.external.yml','-f','site.yml')):
                self.assertEqual(model(*args),model(*args,launcher=True))
            saved='COMPOSE_PATH_SEPARATOR=|\nCOMPOSE_FILE=compose.external.yml|site.yml\n'
            (root/'.env').write_text(saved)
            self.assertEqual(model(),model(launcher=True))
            self.assertEqual((root/'.env').read_text(),saved)
            env['COMPOSE_FILE']='docker-compose.yml'
            self.assertEqual(model(),model(launcher=True))

    def test_standalone_transition(self):
        for kind in ("existing", "bundled-existing"):
            for mode in ("files", "auto", "step-ca"):
                with self.subTest(kind=kind, mode=mode), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    shutil.copyfile(ROOT / "migration/3.3.0" / f"compose.{kind}.https.yml", root / "compose.yml")
                    callback = "https://localhost:9345/api/auth/oidc/callback"
                    old = "docker-compose.yml:docker-compose.https.yml"
                    if kind.startswith("bundled"):
                        old += ":docker-compose.ca.yml"
                    config = (f"COMPOSE_FILE={old}\nSTEP_UI_TLS_MODE={mode}\n"
                              f"STEP_UI_HTTPS_PORT=9345\nOIDC_REDIRECT_URL={callback}\n"
                              "STEP_UI_UID=12345\nSTEP_UI_GID=12346\n")
                    (root / ".env").write_text(config.replace(old, "compose.yml"))
                    model = json.loads(subprocess.check_output(
                        ["docker", "compose", "config", "--format", "json"], cwd=root,
                        env={k: os.environ[k] for k in ("PATH","HOME","DOCKER_CONFIG") if k in os.environ}))
                    services = model["services"]
                    self.assertFalse({"frontend","backend","caddy"} & services.keys())
                    ui = services["step-ui"]
                    self.assertEqual(ui["user"], "12345:12346")
                    port, = ui["ports"]
                    self.assertEqual((port["target"],port["published"]), (8443,"9345"))
                    env = ui["environment"]
                    self.assertEqual(env["STEP_UI_TLS_MODE"],mode)
                    self.assertEqual(env["STEP_UI_PUBLISHED_HTTPS"],"127.0.0.1:9345")
                    self.assertEqual(env["OIDC_REDIRECT_URL"],callback)
                    mounts = {v["target"]:v for v in ui["volumes"]}
                    self.assertEqual(mounts[env["STEP_UI_TLS_DIR"]]["source"],"proxy-certs")
                    self.assertTrue(mounts["/supplied"]["read_only"])
                    self.assertTrue(mounts["/app/state"]["volume"]["nocopy"])

    def test_file_secrets(self):
        paths = {name + "_FILE": "/run/secrets/" + name.lower() for name in (
            "PROVISIONER_PASSWORD", "INITIAL_ADMIN_PASSWORD", "OIDC_CLIENT_SECRET",
        )}
        services = render(**paths)["services"]
        for key, path in paths.items():
            self.assertEqual(services["step-ui"]["environment"][key], path)

    def test_retired_tokens_signal_migration_without_forwarding_values(self):
        for overlays in [(), ("docker-compose.https.yml",)]:
            for key in [None, *sorted(RETIRED)]:
                with self.subTest(overlays=overlays, key=key):
                    settings = dict.fromkeys(RETIRED, "")
                    if key:
                        settings[key] = "/private/test-value"
                    services = render(*overlays, **settings)["services"]
                    self.assertNotIn("/private/test-value", json.dumps(services))
                    for name in ("step-ui",):
                        self.assertTrue(RETIRED.isdisjoint(services[name]["environment"]))
                    for name in ("step-ui",):
                        self.assertEqual(services[name]["environment"]["STEP_UI_RETIRED_API_TOKEN"],
                                         "1" if key else "")

    @unittest.skipUnless(os.name == "posix", "requires a POSIX shell")
    def test_retired_token_stops_compose_before_data_setup(self):
        init = render("docker-compose.ca.yml", API_AUTH_TOKEN_FILE="/private/test-value")["services"]["init-data"]
        command = init["command"].copy()
        # Compose config escapes literal dollars for reuse. Never touch a real data directory.
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "existing").touch()
            command[2] = command[2].replace("$$", "$").replace("/app/data", ".")
            result = subprocess.run(command, cwd=directory, env=init["environment"],
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("docs/migration.md#api-auth-token", result.stderr)
            self.assertNotIn("/private/test-value", result.stdout + result.stderr)

    def test_example_secret_mounts(self):
        # Render the documented mount in a disposable standalone file.
        guide = (ROOT/'docs/deployment.md').read_text()
        mount = guide.split('```yaml\n')[1].split('```')[0]
        template = (ROOT/'samples/compose.external.yml').read_text()
        start = template.index('    volumes:\n', template.index('  step-ui:\n')) + len('    volumes:\n')
        import textwrap
        model = template[:start]+textwrap.indent(mount,'      ')+template[start:]
        env = dict(PATH=os.environ['PATH'],HOME=os.environ['HOME'],
                   CA_URL='https://ca.invalid',CA_ROOT_FINGERPRINT='a'*64,PROVISIONER_NAME='fixture',
                   PROVISIONER_PASSWORD_FILE='/run/secrets/provisioner_password')
        services = json.loads(subprocess.check_output(
            ['docker','compose','-p','secret-test','-f','-','config','--format','json'],
            input=model,text=True,env=env))['services']
        mounts = [(name,v) for name,svc in services.items() for v in svc['volumes']
                  if v['target']=='/run/secrets/provisioner_password']
        (name,volume), = mounts
        self.assertEqual(name,'step-ui')
        self.assertTrue(volume['read_only'])
        self.assertFalse(volume['bind'].get('create_host_path',False))
        backend = services["step-ui"]["environment"]
        self.assertEqual(backend["PROVISIONER_PASSWORD"], "")
        self.assertEqual(backend["PROVISIONER_PASSWORD_FILE"], "/run/secrets/provisioner_password")

    def test_local_ports_use_loopback(self):
        services = render()["services"]
        self.assertEqual(set(services), {"step-ui"})
        for name, port in [("step-ui", 3000)]:
            (binding,) = services[name]["ports"]
            self.assertEqual(
                (binding["host_ip"], int(binding["published"]), binding["target"]),
                ("127.0.0.1", port, 8080),
            )

    def test_fork_runtime_configuration(self):
        origin = "https://step.example.test"
        api_url = "https://api.example.test"
        services = render(
            API_URL="", NEXT_PUBLIC_API_URL=api_url, STEP_UI_ORIGIN="",
            CORS_ALLOWED_ORIGIN=origin,
            INITIAL_ADMIN_USERNAME="owner", INITIAL_ADMIN_PASSWORD="test-bootstrap-password",
            OIDC_ISSUER_URL="https://identity.example.test",
        )["services"]
        backend = services["step-ui"]["environment"]
        self.assertTrue(backend["STEP_UI_LEGACY"])
        self.assertEqual(backend["STEP_UI_ORIGIN"], origin)
        self.assertEqual(backend["OIDC_ISSUER_URL"], "https://identity.example.test")
        self.assertEqual(backend["INITIAL_ADMIN_USERNAME"], "owner")
    def test_custom_http_ports_drive_both_browser_addresses(self):
        services = render(STEP_UI_PORT="3131", STEP_UI_API_PORT="8181")["services"]
        for name, internal, published in [("step-ui", 8080, 3131)]:
            (port,) = services[name]["ports"]
            self.assertEqual((port["host_ip"], port["target"], int(port["published"])),
                             ("127.0.0.1", internal, published))
        self.assertTrue(services["step-ui"]["environment"]["STEP_UI_LEGACY"])
        self.assertEqual(services["step-ui"]["environment"]["STEP_UI_ORIGIN"], "http://localhost:3131")

    def test_https_port_and_legacy_binding(self):
        for extra, expected in [({}, "9443"), ({"STEP_UI_HTTPS_BIND": "127.0.0.1:8343"}, "8343")]:
            services = render("docker-compose.https.yml", STEP_UI_HOST="ui.example.test",
                              STEP_UI_HTTPS_PORT="9443", **extra)["services"]
            (published,) = services["step-ui"]["ports"]
            self.assertEqual(str(published["published"]), expected)
            self.assertEqual(published["target"], 8443)
            self.assertEqual(services["step-ui"]["environment"]["STEP_UI_PUBLISHED_HTTPS"],
                             extra.get("STEP_UI_HTTPS_BIND", "127.0.0.1:" + expected))

    def test_explicit_browser_urls_take_precedence(self):
        explicit = "https://ui.example.test"
        for overrides, expected in [
            ({"NEXT_PUBLIC_API_URL": "https://legacy.example.test"}, "https://legacy.example.test"),
            ({"API_URL": "/", "NEXT_PUBLIC_API_URL": "https://legacy.example.test"}, "/"),
        ]:
            services = render(STEP_UI_ORIGIN=explicit, STEP_UI_API_PORT="8989", **overrides)["services"]
            self.assertTrue(services["step-ui"]["environment"]["STEP_UI_LEGACY"])
            self.assertEqual(services["step-ui"]["environment"]["STEP_UI_ORIGIN"], explicit)
        settings = render("docker-compose.https.yml", STEP_UI_HOST="internal.example.test",
                          STEP_UI_ORIGIN=explicit, STEP_UI_HTTPS_PORT="9443")
        self.assertEqual(settings["services"]["step-ui"]["environment"]["STEP_UI_ORIGIN_EXPLICIT"], "1")

    def test_https_proxy_and_isolation(self):
        config = render(
            "docker-compose.https.yml",
            STEP_UI_HOST="ui.example.test",
        )
        services = config["services"]
        self.assertEqual({name for name, svc in services.items() if svc.get("ports")}, {"step-ui"})
        (port,) = services["step-ui"]["ports"]
        self.assertEqual((int(port["published"]), port["target"]), (443, 8443))
        api = services["step-ui"]
        self.assertEqual(api["environment"]["STEP_UI_ORIGIN"], "https://ui.example.test")
        self.assertEqual(api["environment"]["STEP_UI_ORIGIN_EXPLICIT"], "")
        self.assertEqual(api["environment"]["STEP_UI_PUBLISHED_HTTPS"], "127.0.0.1:443")
        self.assertNotIn("STEP_UI_TRUSTED_PROXY", api["environment"])
        self.assertEqual(set(services), {"init-tls","step-ui"})
        self.assertEqual(api["environment"]["PORT"], "8443")

    def test_release_images_and_custom_port(self):
        refs = {
            name: f"registry.example.test/{name}:saved"
            for name in ("step-ui",  )
        }
        images = {"STEP_UI_IMAGE": refs["step-ui"]}
        origin = "https://ui.example.test:8443"
        services = render(
            "docker-compose.https.yml",
            STEP_UI_HOST="ui.example.test",
            STEP_UI_ORIGIN=origin,
            STEP_UI_HTTPS_BIND="127.0.0.1:8443",
            **images,
        )["services"]
        for name, ref in refs.items():
            self.assertEqual(services[name]["image"], ref)
        (published,) = services["step-ui"]["ports"]
        self.assertEqual((published["host_ip"], int(published["published"])), ("127.0.0.1", 8443))
        self.assertEqual(services["step-ui"]["environment"]["STEP_UI_ORIGIN"], origin)

    def test_default_https_uses_localhost_and_managed_tls(self):
        services = render("docker-compose.https.yml")["services"]
        self.assertEqual(services["step-ui"]["environment"]["STEP_UI_TLS_HOST"], "localhost")
        self.assertEqual(services["step-ui"]["ports"][0]["host_ip"], "127.0.0.1")
        self.assertEqual(services["step-ui"]["depends_on"]["init-tls"]["condition"],
                         "service_completed_successfully")
        self.assertTrue(next(v for v in services["step-ui"]["volumes"] if v["target"] == "/supplied")["read_only"])
        self.assertEqual(services["init-tls"]["network_mode"], "none")

    def test_lan_bind_with_bundled_ca_inherits_ui_host(self):
        services = render("docker-compose.https.yml", "docker-compose.ca.yml",
                          STEP_UI_BIND_ADDRESS="0.0.0.0", STEP_UI_HOST="192.0.2.10")["services"]
        for name in ("step-ca", "step-ui"):
            self.assertEqual(services[name]["ports"][0]["host_ip"], "0.0.0.0")
        self.assertEqual([p["target"] for p in services["step-ui"]["ports"]],[8443])
        self.assertEqual(services["step-ui"]["environment"]["CA_PUBLIC_URL"], "https://192.0.2.10:9000")

    def test_https_backend_origin_inputs(self):
        explicit = "https://public.example.test"
        for overrides in [{}, {"CORS_ALLOWED_ORIGIN": explicit},
                          {"STEP_UI_ORIGIN": explicit, "CORS_ALLOWED_ORIGIN": "https://legacy.example.test"}]:
            services = render("docker-compose.https.yml", STEP_UI_HOST="internal.example.test",
                              STEP_UI_HTTPS_PORT="9443", **overrides)["services"]
            backend = services["step-ui"]["environment"]
            self.assertEqual(backend["STEP_UI_ORIGIN"], explicit if overrides else "https://internal.example.test")
            self.assertEqual(bool(backend["STEP_UI_ORIGIN_EXPLICIT"]), bool(overrides))
            self.assertEqual(backend["STEP_UI_PUBLISHED_HTTPS"], "127.0.0.1:9443")

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash on POSIX")
    def test_setup_renders_https_with_a_site_override_from_outside_project(self):
        with tempfile.TemporaryDirectory() as directory:
            override = Path(directory) / "private CA.yml"
            override.write_text("services:\n  step-ui:\n    extra_hosts:\n      - 'ca.example.test:192.0.2.10'\n")
            self.assertEqual(
                render(override, via_setup=True, STEP_UI_HOST="ui.example.test"),
                render("docker-compose.https.yml", override, STEP_UI_HOST="ui.example.test"),
            )

    def test_bundled_ca_bootstrap_and_volume_boundaries(self):
        config = render(
            "docker-compose.ca.yml",
            CA_URL="https://external.example.test",
            PROVISIONER_PASSWORD="external-test-password",
            PROVISIONER_PASSWORD_FILE="/run/secrets/external",
        )
        services = config["services"]
        ca = services["step-ca"]
        backend = services["step-ui"]
        self.assertEqual(backend["depends_on"]["step-ca"]["condition"], "service_started")
        self.assertEqual(ca["depends_on"]["init-ca"]["condition"], "service_completed_successfully")
        self.assertEqual(services["init-ca"]["network_mode"], "none")
        self.assertEqual(backend["environment"]["CA_URL"], "https://step-ca:9000")
        self.assertEqual(backend["environment"]["PROVISIONER_PASSWORD"], "")
        self.assertEqual(backend["environment"]["PROVISIONER_PASSWORD_FILE"], "")
        self.assertEqual(backend["environment"]["CA_PUBLIC_URL"], "https://localhost:9000")
        mounts = {v["source"]: v for v in backend["volumes"]}
        self.assertEqual(set(mounts), {"ca-ui-data", "ca-client"})
        self.assertTrue(mounts["ca-client"]["read_only"])
        self.assertEqual(mounts["ca-ui-data"]["target"], "/app/data")
        self.assertEqual(ca["volumes"][0]["source"], "ca-state")
        # The root key escrow belongs to the initializer alone.
        escrow = {v["source"]: v["target"] for v in services["init-ca"]["volumes"]}
        self.assertEqual(escrow["ca-root-key"], "/escrow")
        self.assertEqual(set(config["volumes"]), {"ca-state", "ca-client", "ca-ui-data", "ca-root-key"})
        for name, service in services.items():
            if name != "init-ca":
                self.assertNotIn("ca-root-key", {v["source"] for v in service.get("volumes", [])})
        (port,) = ca["ports"]
        self.assertEqual((port["host_ip"], int(port["published"])), ("127.0.0.1", 9000))

    def test_bundled_ca_with_https_in_either_file_order(self):
        flags = {
            "STEP_UI_HOST": "ui.example.test",
            "BUNDLED_CA_HOST": "ca.example.test",
            "BUNDLED_CA_PORT": "9443",
        }
        for overlays in [
            ("docker-compose.https.yml", "docker-compose.ca.yml"),
            ("docker-compose.ca.yml", "docker-compose.https.yml"),
        ]:
            with self.subTest(overlays=overlays):
                services = render(*overlays, **flags)["services"]
                backend = services["step-ui"]
                self.assertEqual(backend["environment"]["CA_PUBLIC_URL"], "https://ca.example.test:9443")
                self.assertEqual(set(backend["networks"]), {"default", "ca_egress"})
                self.assertEqual(set(services["step-ca"]["networks"]), {"ca_egress"})
                published = {name for name, svc in services.items() if svc.get("ports")}
                self.assertEqual(published, {"step-ui", "step-ca"})


if __name__ == "__main__":
    unittest.main()
