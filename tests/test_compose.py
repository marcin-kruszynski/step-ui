"""Validate the rendered local and HTTPS Compose configurations."""

import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def render(*overlays, wrapper=False, **settings):
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("COMPOSE_", "STEP_UI_"))
    }
    env.update(settings)
    if wrapper:
        command = [str(ROOT / "step-ui-compose.sh")]
        cwd = ROOT.parent
    else:
        command = ["docker", "compose", "-f", "docker-compose.yml"]
        cwd = ROOT
    command.extend(["-p", "step-ui-config-test", "--env-file", str(ROOT / "example.env")])
    for overlay in overlays:
        command.extend(["-f", overlay])
    output = subprocess.check_output(
        [*command, "config", "--format", "json"],
        cwd=cwd, env=env, text=True, stderr=subprocess.PIPE,
    )
    return json.loads(output)


class ComposeTests(unittest.TestCase):
    def test_local_ports_use_loopback(self):
        services = render()["services"]
        self.assertEqual(set(services), {"init-data", "backend", "frontend"})
        for name, port in [("backend", 8080), ("frontend", 3000)]:
            (binding,) = services[name]["ports"]
            self.assertEqual(
                (binding["host_ip"], int(binding["published"]), binding["target"]),
                ("127.0.0.1", port, port),
            )

    def test_fork_runtime_configuration(self):
        origin = "https://step.example.test"
        api_url = "https://api.example.test"
        services = render(
            API_URL="", NEXT_PUBLIC_API_URL=api_url, STEP_UI_ORIGIN="",
            CORS_ALLOWED_ORIGIN=origin, API_AUTH_TOKEN="test-transport-credential",
            INITIAL_ADMIN_USERNAME="owner", INITIAL_ADMIN_PASSWORD="test-bootstrap-password",
            OIDC_ISSUER_URL="https://identity.example.test",
        )["services"]
        frontend = services["frontend"]
        backend = services["backend"]["environment"]
        self.assertEqual(frontend["environment"]["API_URL"], api_url)
        self.assertEqual(frontend["environment"]["STEP_UI_ORIGIN"], origin)
        self.assertEqual(backend["STEP_UI_ORIGIN"], origin)
        self.assertEqual(backend["OIDC_ISSUER_URL"], "https://identity.example.test")
        self.assertEqual(backend["INITIAL_ADMIN_USERNAME"], "owner")
        self.assertEqual(frontend["environment"]["API_AUTH_TOKEN"], backend["API_AUTH_TOKEN"])
        self.assertNotIn("NEXT_PUBLIC_API_AUTH_TOKEN", frontend["environment"])
        self.assertNotIn("INITIAL_ADMIN_PASSWORD", frontend["environment"])
        self.assertNotIn("PROVISIONER_PASSWORD", frontend["environment"])
        self.assertEqual(frontend["depends_on"]["backend"]["condition"], "service_healthy")

    def test_https_proxy_and_isolation(self):
        config = render(
            "docker-compose.https.yml",
            STEP_UI_HOST="ui.example.test",
            STEP_UI_PROXY_PREFIX="10.99.42",
        )
        services = config["services"]
        self.assertEqual({name for name, svc in services.items() if svc.get("ports")}, {"caddy"})
        (port,) = services["caddy"]["ports"]
        self.assertEqual((int(port["published"]), port["target"]), (443, 443))
        api = services["backend"]
        ui = services["frontend"]
        self.assertEqual(ui["environment"]["API_URL"], "/")
        self.assertEqual(api["environment"]["STEP_UI_ORIGIN"], "https://ui.example.test")
        self.assertEqual(set(api["networks"]), {"proxy_net", "ca_egress"})
        self.assertEqual(set(ui["networks"]), {"frontend_net"})
        proxy = services["caddy"]["networks"]
        self.assertEqual(set(proxy), {"frontend_net", "proxy_net"})
        address = proxy["proxy_net"]["ipv4_address"]
        self.assertEqual(address, api["environment"]["STEP_UI_TRUSTED_PROXY"])
        (pool,) = config["networks"]["proxy_net"]["ipam"]["config"]
        self.assertIn(ipaddress.ip_address(address), ipaddress.ip_network(pool["subnet"]))
        self.assertNotIn(ipaddress.ip_address(address), ipaddress.ip_network(pool["ip_range"]))

    def test_release_images_and_custom_port(self):
        refs = {
            name: f"registry.example.test/{name}:saved"
            for name in ("backend", "frontend", "caddy")
        }
        images = {f"STEP_UI_{name.upper()}_IMAGE": ref for name, ref in refs.items()}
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
        (published,) = services["caddy"]["ports"]
        self.assertEqual((published["host_ip"], int(published["published"])), ("127.0.0.1", 8443))
        self.assertEqual(services["backend"]["environment"]["STEP_UI_ORIGIN"], origin)

    def test_https_requires_a_hostname_even_with_an_explicit_origin(self):
        with self.assertRaises(subprocess.CalledProcessError) as failure:
            render("docker-compose.https.yml", STEP_UI_ORIGIN="https://ui.example.test")
        self.assertIn("STEP_UI_HOST", failure.exception.stderr)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash on POSIX")
    def test_wrapper_forwards_a_local_override_from_outside_the_project(self):
        with tempfile.TemporaryDirectory() as directory:
            override = Path(directory) / "private CA.yml"
            override.write_text(
                "services:\n  backend:\n    extra_hosts:\n      - 'ca.example.test:192.0.2.10'\n"
            )
            host = "ui.example.test"
            self.assertEqual(
                render(override, wrapper=True, STEP_UI_HOST=host),
                render("docker-compose.https.yml", override, STEP_UI_HOST=host),
            )


if __name__ == "__main__":
    unittest.main()
