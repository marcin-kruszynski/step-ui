"""Interactive Docker Compose configuration. Run via setup's configure action."""

import argparse
import json

EXTERNAL_ONLY = False
import getpass
import ipaddress
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

BASE = "docker-compose.yml"
HTTPS = "docker-compose.https.yml"
CA = "docker-compose.ca.yml"
ASSIGN = re.compile(r"^[ \t]*(?:export[ \t]+)?([\w.-]+)[ \t]*(?:=|:[ \t]+)[ \t]*(.*)$")


def records(text):
    """Keep original records (including multiline quoted values and comments) for lossless edits."""
    lines = iter(text.splitlines(keepends=True))
    for line in lines:
        match = ASSIGN.match(line.rstrip("\r\n"))
        if not match:
            yield None, "", line
            continue
        key, value = match.groups()
        if value[:1] in ("'", '"', "`"):
            quote = value[0]
            end = re.compile(r"(?<!\\)(?:\\\\)*" + re.escape(quote))
            while not (close := end.search(value, 1)):
                extra = next(lines, None)
                if extra is None:
                    raise ValueError(f"Unclosed quote in {key}. The configuration was not saved.")
                line += extra
                value += "\n" + extra.rstrip("\r\n")
            value = value[1 : close.end() - 1]
            if quote == '"':
                value = re.sub(
                    r'\\([\\"nrt])',
                    lambda m: {"n": "\n", "r": "\r", "t": "\t"}.get(m[1], m[1]),
                    value,
                )
                value = value.replace("$$", "$")
            elif quote == "'":
                value = value.replace("\\'", "'")
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        yield key, value, line


def encode(value):
    if re.fullmatch(r"[a-zA-Z0-9._:/|@+-]*", value):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$") + '"'


def validate_selection(tmp, fresh=False):
    # Use exactly the environment that the launcher applies after commit.
    import subprocess
    env = os.environ.copy()
    for key in """COMPOSE_FILE COMPOSE_PATH_SEPARATOR COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE
        STEP_UI_BIND_ADDRESS STEP_UI_LAN_REQUESTED STEP_UI_LOOPBACK_REQUESTED STEP_UI_HOST STEP_UI_TLS_MODE
        STEP_UI_PORT STEP_UI_API_PORT STEP_UI_HTTPS_PORT STEP_UI_HTTPS_BIND BUNDLED_CA_BIND
        BUNDLED_CA_HOST BUNDLED_CA_PORT BUNDLED_CA_MAX_CERT_DAYS CA_URL CA_ROOT_FINGERPRINT PROVISIONER_NAME
        PROVISIONER_PASSWORD STEP_UI_ORIGIN CORS_ALLOWED_ORIGIN API_URL NEXT_PUBLIC_API_URL""".split():
        env.pop(key, None)
    if subprocess.call([sys.executable, "-IB", "scripts/preflight.py", "preview-new" if fresh else "start", "--env-file", str(tmp)], env=env):
        raise ValueError("Selection refused. The existing configuration was preserved.")


def save(path, original, template, edits, validate=False, fresh=False):
    if path.is_symlink():
        raise ValueError("Configure the target of the .env symlink directly.")
    lines = []
    remaining = dict(edits)
    for key, old_value, raw in records(original if original is not None else template):
        if key not in edits:
            lines.append(raw)
        elif key in remaining:
            value = remaining.pop(key)
            if value is not None:
                lines.append(raw if value == old_value else f"{key}={encode(value)}\n")
    if lines and not lines[-1].endswith("\n"):
        lines.append("\n")
    lines.extend(f"{k}={encode(v)}\n" for k, v in remaining.items() if v is not None)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as out:
        tmp = Path(out.name)
        try:
            out.writelines(lines)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            if validate:
                validate_selection(tmp, fresh)
            if (
                path.is_symlink()
                or (path.read_bytes().decode() if path.exists() else None) != original
            ):
                raise ValueError(".env changed during setup. Run the wizard again.")
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def ask(label, default, validate=lambda value: value):
    while True:
        answer = input(f"{label} [{default}]: ").strip() or default
        try:
            return validate(answer)
        except ValueError as err:
            print(err)


def yes(label, default):
    while True:
        value = input(f"{label} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
        if not value:
            return default
        if value in ("y", "yes"):
            return True
        if value in ("n", "no"):
            return False
        print("Enter y or n.")


def port(value):
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise ValueError("Enter a port between 1 and 65535.")
    return str(int(value))


def hostname(value):
    if len(value) > 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
        for part in value.split(".")
    ):
        raise ValueError("Enter a DNS name or IPv4 address without a scheme, port or path.")
    if all(c.isdigit() or c == "." for c in value):
        ipaddress.IPv4Address(value)
    return value.lower()


def remote_host(value):
    name = hostname(value)
    if name == "localhost" or name.endswith(".localhost"):
        raise ValueError("Enter the server's LAN address or DNS name.")
    try:
        addr = ipaddress.ip_address(name)
    except ValueError:
        return name
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        raise ValueError("Enter the server's LAN address or DNS name.")
    return name


def loopback(address):
    try:
        return ipaddress.ip_address(address.strip("[]")).is_loopback
    except ValueError:
        return address.lower() == "localhost"


def ca_url(value):
    url = urlsplit(value)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or any(char.isspace() for char in value)
        or url.query
        or url.fragment
    ):
        raise ValueError("Enter an HTTPS URL for the CA.")
    if url.port is not None:
        port(str(url.port))
    return value.rstrip("/")


def fingerprint(value):
    value = value.replace(":", "").lower()
    if not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("Enter the SHA-256 fingerprint from your CA.")
    return value


def configure(directory, args):
    path = directory / ".env"
    template = (directory / "example.env").read_text()
    original = path.read_bytes().decode() if path.exists() else None
    fresh = getattr(args, "new", False)
    print("New creates an empty inventory. Configure restarts a verified 4.x installation.")
    print("For 3.x, stop here. Preserve .env and run doctor and migrate on separate copies.")
    if not fresh and getattr(args, "validate", False) and original is None:
        raise ValueError("Restore the complete 4.x configuration and inventory. Use new only for a first installation.")
    if fresh:
        if original is not None or any((directory / f).exists() for f in (".step-ui-inventory", ".step-ui-inventory.pending")):
            raise ValueError("Existing configuration. Restore the complete set before running doctor.")
        if input("Type NEW to create a new installation, or press Enter to cancel: ") != "NEW":
            return False
    existing = {k: v for k, v, _ in records(original or "") if k}
    obsolete = set(existing) & {
        "STEP_UI_API_PORT", "API_URL", "NEXT_PUBLIC_API_URL", "INTERNAL_BACKEND_URL",
        "STEP_UI_FRONTEND_IMAGE", "STEP_UI_BACKEND_IMAGE", "API_AUTH_TOKEN", "API_AUTH_TOKEN_FILE",
        "NEXT_PUBLIC_API_AUTH_TOKEN", "NEXT_PUBLIC_API_AUTH_TOKEN_FILE",
    }
    if obsolete:
        raise ValueError("Check old API clients and docs/migration.md before removing " +
                         ", ".join(sorted(obsolete)) + ". No files changed.")
    values = {k: v for k, v, _ in records(template) if k} | existing
    edits = {}
    file_list = values.get("COMPOSE_FILE", "")
    separator = values.get("COMPOSE_PATH_SEPARATOR") or (
        ";" if ";" in file_list or re.match(r"[A-Za-z]:[\\/]", file_list) else ":"
    )
    files = [f.removeprefix("./") for f in values.get("COMPOSE_FILE", "").split(separator) if f]
    print("Step UI setup. Press Enter to accept a default. Ctrl+C cancels before saving.")
    if EXTERNAL_ONLY:
        print("External CA only. Bundled CA blocked by vulnerability scan.")
        if args.with_ca or CA in files:
            raise ValueError("Bundled issuer blocked.")
    bundled = not EXTERNAL_ONLY and yes("Run a bundled Step CA?", args.with_ca or CA in files)
    common_bind = values.get("STEP_UI_BIND_ADDRESS") or "127.0.0.1"
    bind = common_bind
    previous_https = existing.get("STEP_UI_HTTPS_BIND")
    if previous_https:
        published = previous_https.replace("${STEP_UI_BIND_ADDRESS}", bind)
        interface = re.match(r"^(\[[^]]+\]|[\w.-]+):", published)
        if interface:
            bind = interface[1]
        elif ":" not in published:
            bind = "0.0.0.0"
    was_remote = not loopback(bind)
    if (
        bind not in ("127.0.0.1", "0.0.0.0")
        and not args.lan
        and not args.loopback
        and yes(f"Keep the current interface binding {bind}?", True)
    ):
        lan = was_remote
    else:
        lan = yes("Allow other devices to connect to this server?", args.lan or (was_remote and not args.loopback))
        bind = "0.0.0.0" if lan else "127.0.0.1"
    transport=directory / ".step-ui-transport"
    history=json.loads(transport.read_text()) if transport.is_file() else {}
    prior_tls=history.get("mode") in ("files","step-ca")
    https = yes("Use HTTPS for the UI?", args.https or HTTPS in files or prior_tls)
    if prior_tls and not https:
        raise ValueError("Restore HTTPS. To retire HTTPS, stop writes, preserve the transport record and review docs/migration.md.")
    used_ports = set()

    def choose_port(key, label, default):
        def available(value):
            number = port(value)
            if number in used_ports:
                raise ValueError("This port is already selected for another service.")
            return number

        edits[key] = ask(label, default, available)
        used_ports.add(edits[key])

    edits["STEP_UI_BIND_ADDRESS"] = bind
    host = "localhost"
    if https or lan:
        default = values.get("STEP_UI_HOST") or ("" if lan else "localhost")
        if lan and default and (loopback(default) or default.lower().endswith(".localhost")):
            default = ""
        if was_remote and not lan:
            default = "localhost"
        host = ask("UI hostname or IP", default, remote_host if lan else hostname)
    edits["STEP_UI_HOST"] = host if https or lan else None
    if not https:
        edits["STEP_UI_TLS_MODE"] = "off"
    if https:
        choose_port(
            "STEP_UI_HTTPS_PORT",
            "Published HTTPS port",
            port_default(values, "STEP_UI_HTTPS_BIND", "STEP_UI_HTTPS_PORT", "443"),
        )
        edits["STEP_UI_HTTPS_BIND"] = None

        def tls_mode(value):
            if value == "step-ca":
                return value
            if value not in ("auto", "files"):
                raise ValueError("Choose auto, step-ca or files.")
            supplied = [directory / "tls" / name for name in (values.get("STEP_UI_TLS_CERT_FILE") or "cert.pem", values.get("STEP_UI_TLS_KEY_FILE") or "privkey.pem")]
            have = [p.is_file() and p.stat().st_size > 0 for p in supplied]
            record = directory / ".step-ui-transport"
            previous = json.loads(record.read_text()).get("last") if record.is_file() else None
            if value == "auto" and lan and not all(have):
                raise ValueError("For LAN explicitly choose step-ca or supply both files.")
            if (
                previous == "files" or existing.get("STEP_UI_TLS_MODE") == "files"
                or any(values.get("STEP_UI_TLS_" + k + "_FILE") for k in ("CERT", "KEY"))
                or value == "files" or any(p.exists() or p.is_symlink() for p in supplied)
            ) and not all(have):
                raise ValueError(
                    "Provide both TLS files, or enter step-ca to use generated certificates."
                )
            return value

        edits["STEP_UI_TLS_MODE"] = ask(
            "TLS source (auto prefers existing PEM files, step-ca issues a certificate, files requires your PEM pair)",
            (values.get("STEP_UI_TLS_MODE") if values.get("STEP_UI_TLS_MODE") != "off" else None) or "auto",
            tls_mode,
        )
    else:
        choose_port("STEP_UI_PORT", "Published UI port", values.get("STEP_UI_PORT") or "3000")
    if bundled:
        ca_bind = existing.get("BUNDLED_CA_BIND")
        was_shared = not loopback(ca_bind) if ca_bind else CA in files and not loopback(common_bind)
        share_ca = lan and yes(
            "Also make the Step CA port accessible from the network?",
            was_shared,
        )
        ca_host = values.get("BUNDLED_CA_HOST") or host
        if share_ca and ca_host in ("localhost", "127.0.0.1"):
            ca_host = host
        if not share_ca and (lan or was_remote):
            ca_host = "localhost"
        edits["BUNDLED_CA_HOST"] = ask(
            "CA hostname or IP for clients",
            ca_host,
            remote_host if share_ca else hostname,
        )
        choose_port(
            "BUNDLED_CA_PORT",
            "Published CA port",
            values.get("BUNDLED_CA_PORT") or "9000",
        )
        def maximum_days(value):
            if value == "keep":
                return None
            if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 106751:
                raise ValueError("Enter 1 to 106751 days, or keep.")
            return str(int(value))

        edits["BUNDLED_CA_MAX_CERT_DAYS"] = ask(
            "Maximum certificate lifetime in days for the UI provisioner (keep preserves an existing CA policy)",
            values.get("BUNDLED_CA_MAX_CERT_DAYS") or ("keep" if original is not None else "365"),
            maximum_days,
        )
        if lan and not share_ca:
            edits["BUNDLED_CA_BIND"] = "127.0.0.1"
        elif share_ca and ca_bind and was_shared:
            edits["BUNDLED_CA_BIND"] = ca_bind
        else:
            edits["BUNDLED_CA_BIND"] = None
    else:
        try:
            default_url = ca_url(values.get("CA_URL") or "")
        except ValueError:
            default_url = ""
        edits["CA_URL"] = ask("External CA URL reachable from Docker", default_url, ca_url)
        edits["CA_ROOT_FINGERPRINT"] = ask(
            "Trusted root fingerprint",
            values.get("CA_ROOT_FINGERPRINT") or "",
            fingerprint,
        )

        def required(value):
            if not value:
                raise ValueError("A provisioner name is required.")
            return value

        edits["PROVISIONER_NAME"] = ask(
            "JWK provisioner name",
            values.get("PROVISIONER_NAME") or "ui-admin",
            required,
        )
        saved = existing.get("PROVISIONER_PASSWORD") not in (
            None,
            "",
            "your-provisioner-password-here",
        )
        while True:
            secret = getpass.getpass(
                "Provisioner password"
                + (" (Enter keeps the saved password)" if saved else "")
                + ": "
            )
            if secret:
                confirm = getpass.getpass("Confirm provisioner password: ")
                if confirm != secret:
                    print("Passwords differ. Try again.")
                    continue
                edits["PROVISIONER_PASSWORD"] = secret
                break
            if saved:
                break
            print("A provisioner password is required.")

    selected = [BASE] + ([HTTPS] if https else []) + ([CA] if bundled else [])
    extras = [f for f in files if f not in (BASE, HTTPS, CA)]
    if not files and not args.override:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        try:
            from preflight import auto_override
            extras = auto_override(directory)
        finally:
            sys.path.pop(0)
    if files and (HTTPS in files)==https and (CA in files)==bundled:
        selected, extras = files, []
    if args.override and args.override not in selected + extras:
        extras.append(args.override)
    if any("|" in f for f in selected + extras):
        raise ValueError("A Compose path contains the list separator |.")
    # Preserve the original spelling, order and separator for an unchanged list.
    if selected + extras != files:
        if bundled or https or extras or (directory / "compose.yml").exists():
            edits.update(COMPOSE_PATH_SEPARATOR="|", COMPOSE_FILE="|".join(selected + extras))
        else:
            edits.update(COMPOSE_PATH_SEPARATOR=None, COMPOSE_FILE=None)
    # Custom reverse-proxy URLs remain an explicit operator choice.
    network_changed = https != (HTTPS in files) or any(
        key in edits and values.get(key) != edits[key]
        for key in (
            "STEP_UI_HOST",
            "STEP_UI_PORT",
            "STEP_UI_HTTPS_PORT",
            "STEP_UI_BIND_ADDRESS",
        )
    )
    for key in (
        "STEP_UI_ORIGIN",
        "CORS_ALLOWED_ORIGIN",
    ):
        if existing.get(key) and not yes(f"Keep existing {key} override?", not network_changed):
            edits[key] = None
    target = (
        f"https://{host}:{edits['STEP_UI_HTTPS_PORT']}"
        if https
        else f"http://{host}:{edits['STEP_UI_PORT']}"
    )
    target = next(
        (
            existing[key]
            for key in ("STEP_UI_ORIGIN", "CORS_ALLOWED_ORIGIN")
            if existing.get(key) and key not in edits
        ),
        target,
    )
    print(f"UI {target} and API {target}/api (Docker interface {bind})")
    print("Inventory: " + ("ca-ui-data volume. Issuer keys: ca-state volume. Root key: separate ca-root-key volume, see docs/operations.md#root-key-escrow." if bundled else "./data on this host."))
    if extras:
        print("Check additional Compose files for mount and address overrides before saving.")
    if https:
        supplied = (directory / "tls" / (values.get("STEP_UI_TLS_CERT_FILE") or "cert.pem")).is_file()
        mode = edits["STEP_UI_TLS_MODE"]
        manual = mode == "files" or (mode == "auto" and supplied)
        print("Step UI uses your TLS files. Renew them yourself." if manual else
              "Step UI renews the HTTPS certificate in proxy-certs using Step CA.")
    elif lan:
        print("Warning: HTTP sends credentials without encryption. Use HTTPS on shared networks.")
    if bundled:
        print(
            f"Bundled Step CA https://{edits['BUNDLED_CA_HOST']}:{edits['BUNDLED_CA_PORT']} "
            f"(Docker interface {edits['BUNDLED_CA_BIND'] or bind})"
        )
    else:
        print(f"External Step CA {edits['CA_URL']}")
    print(
        "Applying the selection stops any optional Step UI services removed from this project. Volumes are preserved."
    )
    if not yes("Save .env and start these services?", True):
        return False
    save(path, original, template, edits, getattr(args, "validate", False), fresh)
    return True


def port_default(values, bind, key, fallback):
    direct = values.get(key) or fallback
    binding = values.get(bind) or direct
    binding = binding.replace("${" + key + "}", direct).replace("$" + key, direct)
    return binding.rsplit(":", 1)[-1]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.set_defaults(validate=True)
    parser.add_argument("--new", action="store_true")
    parser.add_argument("--with-ca", action="store_true", help=argparse.SUPPRESS if EXTERNAL_ONLY else None)
    parser.add_argument("--https", action="store_true")
    bind = parser.add_mutually_exclusive_group()
    bind.add_argument("--lan", action="store_true")
    bind.add_argument("--loopback", action="store_true")
    parser.add_argument("--override")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("Run configure in an interactive terminal.")
    try:
        sys.exit(0 if configure(Path.cwd(), parser.parse_args()) else 1)
    except (EOFError, KeyboardInterrupt):
        sys.exit("Setup cancelled.")
    except (OSError, ValueError) as err:
        sys.exit(str(err))
