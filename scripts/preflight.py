"""Inspect Compose in memory. Never print rendered configuration or secret values."""
import hashlib
import ipaddress
import tarfile
import tempfile
import re
from urllib.parse import urlsplit
import gzip
from pathlib import Path
import json
import os
import subprocess
import sys

LEGACY = {
    "STEP_UI_API_PORT", "API_URL", "NEXT_PUBLIC_API_URL", "INTERNAL_BACKEND_URL",
    "STEP_UI_FRONTEND_IMAGE", "STEP_UI_BACKEND_IMAGE", "API_AUTH_TOKEN",
    "NEXT_PUBLIC_API_AUTH_TOKEN", "API_AUTH_TOKEN_FILE", "NEXT_PUBLIC_API_AUTH_TOKEN_FILE",
}


def reject(keys):
    if keys:
        sys.exit("Step UI now serves the panel and API at one address. Found " + ", ".join(sorted(keys))
                 + ". Check clients using STEP_UI_API_PORT. Back up the inventory and review "
                 "docs/migration.md before switching to step-ui, STEP_UI_IMAGE and STEP_UI_ORIGIN. "
                 "For 3.x run doctor and migrate on separate copies. Remove shared tokens. No services were changed.")


RECORD = Path(".step-ui-inventory")
TLS_RECORD = Path(".step-ui-transport")
EXTERNAL_ONLY = False
PENDING = Path(".step-ui-inventory.pending")


def mount(model, service, target):
    item, = (m for m in model["services"][service]["volumes"] if m["target"] == target)
    source = item["source"]
    if item["type"] == "volume":
        source = model["volumes"][source]["name"]
        if item.get("volume", {}).get("subpath"):
            sys.exit("Inventory volume subpaths are unsupported.")
    elif item["type"] == "bind":
        source = str(Path(source).resolve())
    else:
        sys.exit("Use a persistent volume or directory.")
    return item["type"], source


def inventory_exists(data, model):
    kind, source = data
    if kind == "bind":
        db = Path(source) / "certs.db"
        if db.is_file() and db.stat().st_size > 0:
            return True
        if os.path.lexists(db) or (db.parent / ".step-ui-owner/opened").exists():
            sys.exit("Inventory database missing or empty. Restore the matching inventory.")
        return False
    # An uncreated volume is normal before the first up. Do not mount it.
    names = subprocess.check_output(["docker", "volume", "ls", "--format", "{{.Name}}",
                                     "--filter", "name=^" + re.escape(source) + "$"],
                                    text=True, stderr=subprocess.DEVNULL)
    if source not in names.splitlines():
        return False
    helper = verified_id("ui", "init-data") if PACKAGED is not None else model["services"]["step-ui"]["image"]
    probe = subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--user", model["services"]["step-ui"]["user"],
                            "--read-only", "--log-driver", "none", "--mount",
                            f"type=volume,source={source},target=/inventory,readonly,volume-nocopy",
                            helper, "sh", "-ec",
                            "test -s /inventory/certs.db && exit 0; "
                            "test ! -e /inventory/certs.db && test ! -e /inventory/.step-ui-owner/opened && exit 1; exit 2"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if probe.returncode not in (0, 1):
        sys.exit("Cannot verify inventory volume. Check storage and restore the matching inventory.")
    return probe.returncode == 0


def pairing(model, live, compose, phase, files):
    ui = model["services"]["step-ui"]
    env = ui["environment"]
    if env.get("DB_PATH") != "/app/data/certs.db":
        sys.exit("Keep DB_PATH=/app/data/certs.db and the matching inventory mount.")
    data = mount(model, "step-ui", "/app/data")
    identity = [model["name"], data]
    if "step-ca" in model["services"]:
        state = mount(model, "step-ca", "/home/step")
        client = mount(model, "step-ui", "/run/step-ui-ca")
        if (mount(model, "init-ca", "/inventory") != data or
                mount(model, "init-data", "/app/data") != data or
                mount(model, "init-ca", "/state") != state or
                mount(model, "init-ca", "/client") != client):
            sys.exit("Inconsistent bundled CA and inventory mounts. Restore matching volumes.")
        identity.extend(["bundled", state, client])
    else:
        identity.extend(["external", env.get("CA_URL"), env.get("CA_ROOT_FINGERPRINT")])
    digest = hashlib.sha256(json.dumps(identity).encode()).hexdigest() + "\n"
    conflict = "Inventory or CA changed. Restore the matching project, CA and /app/data. See docs/operations.md."
    for path in (RECORD, PENDING):
        if path.is_symlink() or (path.exists() and path.read_text() != digest):
            if path == PENDING:
                sys.exit(conflict + " Keep the pending reservation until the original pairing is verified.")
            sys.exit(conflict)
    if (phase in ("start", "reserve", "new", "preview-new") and not RECORD.exists() and
            "step-ca" not in model["services"] and not (env.get("CA_ROOT_FINGERPRINT") or "").strip()):
        if PENDING.exists():
            sys.exit("Pending installation without CA_ROOT_FINGERPRINT. Keep the reservation and "
                     "verify the original CA and inventory before recovery.")
        sys.exit("Set CA_ROOT_FINGERPRINT to the trusted SHA-256 fingerprint of your CA root "
                 "and check PROVISIONER_PASSWORD_FILE is readable inside step-ui. Then retry setup.")
    if "step-ui" in live:
        cid = compose("ps", "-aq", "step-ui").strip()
        mounts = json.loads(subprocess.check_output(
            ["docker", "inspect", "-f", "{{json .Mounts}}", cid], stderr=subprocess.DEVNULL))
        old = next(m for m in mounts if m["Destination"] == "/app/data")
        if (old["Type"], old.get("Name") or old["Source"]) != data:
            sys.exit(conflict)
    if phase in ("new", "preview-new"):
        if "step-ca" in model["services"] and any(slot[0] != "volume" for slot in (state,client)):
            sys.exit("Use new bundled volumes. Restore an existing CA and inventory together.")
        if live or RECORD.exists() or PENDING.exists() or Path(".step-ui-inventory").is_symlink():
            sys.exit("Previous installation detected. Restore the complete set and run doctor.")
        if data[0] == "bind" and Path(data[1]).exists() and any(Path(data[1]).iterdir()):
            sys.exit("Existing data. Restore 4.x or use doctor and migrate on a separate copy of 3.x.")
        for volume in model.get("volumes", {}).values():
            name = volume["name"]
            if subprocess.check_output(["docker", "volume", "ls", "-q", "--filter",
                                        "name=^" + re.escape(name) + "$"]).strip():
                sys.exit("Existing volume. Restore the matching set. Do not initialize again.")
        if phase == "preview-new":
            return
    elif phase in ("reserve", "start"):
        if not inventory_exists(data, model) or PENDING.exists():
            sys.exit("Missing inventory or interrupted start. Restore the complete set before running doctor.")
        # No reservations, retirement, init containers or .env replacement before this succeeds.
        maintenance(model, files, "doctor")
        if RECORD.exists() or phase == "start":
            return
    elif phase == "diagnostics":
        # No inventory probe for diagnostics. A packaged installation must
        # still reject a moved UI tag, even when the database is unavailable.
        if PACKAGED is not None:
            verified_id("ui", "init-data")
        return
    elif phase == "fetch":
        return
    elif RECORD.exists():
        if not inventory_exists(data, model):
            sys.exit(conflict)
        return
    elif phase not in ("record", "reconcile"):
        return
    if phase in ("reserve", "new"):
        with PENDING.open("x") as f:
            f.write(digest)
            f.flush()
            os.fsync(f.fileno())
        if phase == "new":
            if data[0] == "bind":
                Path(data[1]).mkdir(mode=0o700, exist_ok=True)
            if "step-ca" in model["services"]:
                compose("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "120", "step-ca")
            compose("run", "--rm", "--no-deps", "--pull", "never", "-T",
                    "-e", "STEP_UI_INSTALL=new", "-e", "STEP_UI_TLS_DIR=", "step-ui", "step-ui", "initialize")
            if not inventory_exists(data, model):
                sys.exit("Incomplete initialization. Keep the reservation and verify the complete set.")
        os.replace(PENDING, RECORD)
        return
    # A failed initializer never authorizes another attempt automatically.
    sys.exit("Incomplete installation. Keep the reservation and check the matching backup.")


def overlaps(left, right):
    if left[0] != right[0]:
        return False
    if left[0] == "volume":
        return left == right
    a, b = Path(left[1]), Path(right[1])
    return a.is_relative_to(b) or b.is_relative_to(a)


def separation(model):
    services = model["services"]
    if any(opts.get("volumes_from") for opts in services.values()):
        sys.exit("Inherited volumes are forbidden. Declare each mount explicitly.")
    if EXTERNAL_ONLY:
        for name,opts in services.items():
            if name not in ("step-ui","init-tls"):
                sys.exit("External CA package only. Bundled issuer blocked.")
            if opts.get("image")!=PACKAGED["ui"][0] or "build" in opts:
                sys.exit("Package image mismatch for "+name)
    if "step-ca" not in services:
        return
    state = mount(model, "step-ca", "/home/step")
    client = mount(model, "step-ui", "/run/step-ui-ca")
    data = mount(model, "step-ui", "/app/data")
    if any(overlaps(a,b) for a,b in ((state,client),(state,data),(client,data))):
        sys.exit("Use disjoint CA, client and inventory storage.")
    escrow = mount(model, "init-ca", "/escrow")
    if any(overlaps(escrow, other) for other in (state, client, data)):
        sys.exit("Use disjoint root key escrow, CA, client and inventory storage.")
    for name in services:
        if name == "init-ca":
            continue
        for item in services[name].get("volumes", []):
            if overlaps(escrow, mount(model, name, item["target"])):
                sys.exit("The root key escrow can only be mounted on the CA initializer.")
    for name in ("step-ui","init-tls","init-data"):
        for item in services.get(name,{}).get("volumes",[]):
            if overlaps(state,mount(model,name,item["target"])):
                sys.exit("Private CA storage cannot be mounted on UI services.")
    for definition in model.get("volumes",{}).values():
        if definition.get("driver_opts") or definition.get("driver","local")!="local":
            sys.exit("Use distinct local volumes without driver aliases.")


def transition(model, saved, previous, mode, storage, supplied, host, bind, cert, key, probe, phase):
    intent=saved.get("switch")
    source=saved.get("last")
    if not intent and (not source or source==mode):
        if (source and previous!=source) or (not source and previous and previous!=mode):
            sys.exit("Restore the saved HTTPS mode.")
        return
    if (source not in ("files","step-ca") or saved.get("mode")!=source or mode==source or
            previous not in (source,mode) or not RECORD.is_file() or RECORD.is_symlink() or
            phase not in ("reserve","start","doctor","record") or not intent and (previous!=source or phase=="record")):
        sys.exit("Restore the original TLS switch and inventory before continuing.")
    # Bind the decision to the stopped installation and the actual storage
    # object, not just a reusable Compose volume name.
    info=subprocess.check_output([*probe,"sh","-ec", """
        cd /managed
        stat -c '%d:%i' .
        test ! -L leaf
        test ! -L .issue
        test ! -e leaf/site.pem.pending && test ! -L leaf/site.pem.pending || exit 1
        denied=no
        if test -e leaf/site.pem.denied || test -L leaf/site.pem.denied; then
            test -f leaf/site.pem.denied && test ! -L leaf/site.pem.denied || exit 1
            test "$(cat mode)" = step-ca || exit 1
            denied=yes
        fi
        others=$(find leaf -mindepth 1 -maxdepth 1 ! -name root.crt ! -name site.pem.denied -print 2>/dev/null || true)
        if test ! -d leaf || test -z "$others"; then
            if test "$(cat mode)" = step-ca; then
                if test "$denied" = yes && test ! -e .issue/ready && test ! -L .issue/ready; then
                    test -f .issue/spent && test ! -L .issue/spent || exit 1
                else
                    test -d leaf && test -f .issue/ready && test ! -L .issue/ready || exit 1
                    test .issue/ready -ef mode
                fi
            elif test -e .issue; then
                test -z "$(ls -A .issue)" || {
                    test "$(ls -A .issue)" = ready && test ! -L .issue/ready && test ! -L .mode-new && test .issue/ready -ef .mode-new || exit 1
                }
            fi
            if test -e leaf/root.crt || test -L leaf/root.crt; then
                test "$(cat mode)" = step-ca && test -f leaf/root.crt && test ! -L leaf/root.crt || exit 1
            fi
            echo empty
        else
            cd leaf
            for f in site.pem root.crt; do test -f "$f" && test -s "$f" && test ! -L "$f" || exit 1; done
            sha256sum site.pem root.crt
            if test -f site.pem.confirmed; then
                test ! -L site.pem.confirmed
                read -r digest prior <site.pem.confirmed
                test "$digest" = "$(sha256sum site.pem | cut -d' ' -f1)" || exit 1
                echo "confirmed $prior"
            fi
        fi
    """],text=True).splitlines()
    empty=info[1:]==["empty"]
    if empty and source=="step-ca":
        sys.exit("Restore the original managed TLS identity.")
    managed=None if empty else [line.split()[0] for line in info[1:3]]
    files=[]
    if mode=="files":
        for name in (cert,key):
            path=Path(supplied[1])/name
            if not path.resolve(strict=True).is_relative_to(Path(supplied[1])) or not path.is_file():
                sys.exit("Restore the selected supplied pair.")
            files.append([name,hashlib.sha256(path.read_bytes()).hexdigest()])
    env=model["services"]["step-ui"]["environment"]
    choice=dict(project=model["name"],inventory=RECORD.read_text().strip(),storage=list(storage),object=info[0],
                source=source,target=mode,requested=env["STEP_UI_TLS_MODE"],host=host,bind=bind,
                key_type=env.get("STEP_UI_TLS_KEY_TYPE"),supplied=list(supplied),files=files)
    if intent is not None:
        if not isinstance(intent,dict) or intent.get("choice")!=choice or set(intent)!={"choice","managed"}:
            sys.exit("Restore the exact pending TLS switch. No automatic change of issuer.")
        old=intent["managed"]
        if old is not None and (not isinstance(old,list) or len(old)!=2 or not all(isinstance(s,str) and re.fullmatch("[0-9a-f]{64}",s) for s in old)):
            sys.exit("Invalid TLS switch identity.")
        if old!=managed and not (previous==mode=="step-ca" and managed and
                (old is None or old[1]==managed[1]) and info[-1]=="confirmed "+(old[0] if old else "empty")):
            sys.exit("TLS identity changed during the pending switch.")
        if previous==mode=="step-ca" and empty:
            if phase=="record":
                sys.exit("Missing issued TLS identity.")
            model["recover_before_sign"]=True
    elif phase=="reserve":
        model["tls_intent"]=dict(saved,switch=dict(choice=choice,managed=managed))


def tls_files(model, phase, live):
    services=model["services"]
    ui=services["step-ui"]
    env=ui["environment"]
    mode=env.get("STEP_UI_TLS_MODE","off")
    secure="init-tls" in services
    if "STEP_UI_RESUME_EMPTY" in env or "STEP_UI_RESUME_BEFORE_SIGN" in env or TLS_RECORD.is_symlink():
        sys.exit("Restore the transport record.")
    saved=json.loads(TLS_RECORD.read_text()) if TLS_RECORD.exists() else {}
    if TLS_RECORD.exists() and (not isinstance(saved,dict) or saved.get("mode") not in ("off","step-ca","files")
            or saved.get("project")!=model["name"] or (saved["mode"]!="off" and
                (not saved.get("storage") or saved.get("last")!=saved["mode"]))):
        sys.exit("Restore the original transport record.")
    if "switch" in saved and (not secure or not isinstance(saved["switch"],dict) or
            not isinstance(saved["switch"].get("choice"),dict) or saved["switch"]["choice"].get("requested")!=mode):
        sys.exit("Restore the exact pending TLS switch.")
    if any(p["target"]!=(8443 if secure else 8080) for p in ui.get("ports",[])):
        sys.exit("Unexpected UI port")
    if not secure:
        if env.get("PORT","8080")!="8080" or env.get("STEP_UI_PUBLISHED_HTTPS") or env.get("STEP_UI_TLS_DIR") or env.get("STEP_UI_TLS_SOURCE_ID") or saved.get("mode") in ("files","step-ca"):
            sys.exit("Previous HTTPS installation. Restore the HTTPS overlay before continuing.")
        if mode not in ("off","auto"):
            sys.exit("Restore the HTTPS overlay or explicitly choose off in configure.")
        if mode=="auto" and (not saved or saved.get("mode")!="off" or {"caddy","init-tls"} & live or env.get("STEP_UI_TLS_SOURCE_ID")):
            sys.exit("Ambiguous legacy HTTPS. Restore the overlay or explicitly select off.")
        if phase=="record":
            model["tls_commit"]=dict(project=model["name"],mode="off",storage=saved.get("storage"),last=saved.get("last"))
        return False
    if env.get("STEP_UI_TLS_DIR")!="/managed" or env.get("PORT")!="8443":
        sys.exit("HTTPS requires STEP_UI_TLS_DIR=/managed and PORT=8443.")
    init=services["init-tls"]["environment"]
    storage=mount(model,"step-ui","/managed")
    if storage!=mount(model,"init-tls","/managed") or saved.get("storage") and list(storage)!=saved["storage"]:
        sys.exit("Restore the original HTTPS storage on both services.")
    for key in ("STEP_UI_TLS_MODE","STEP_UI_TLS_CERT_FILE","STEP_UI_TLS_KEY_FILE"):
        if env.get(key)!=init.get(key):
            sys.exit("TLS settings differ between services.")
    if mode not in ("auto","files","step-ca") or env.get("STEP_UI_TLS_HOST")!=init["STEP_UI_HOST"]:
        sys.exit("Run configure to align HTTPS host and mode.")
    supplied=mount(model,"init-tls","/supplied")
    if supplied[0]!="bind" or supplied!=mount(model,"step-ui","/supplied") or overlaps(supplied,storage):
        sys.exit("Use a separate matching TLS directory.")
    for name in ("step-ui","init-tls"):
        if not all(m.get("read_only") for m in services[name]["volumes"] if m["target"]=="/supplied"):
            sys.exit("Mount supplied TLS files read only.")
    host=init["STEP_UI_HOST"]
    bind=init["STEP_UI_HTTPS_BIND"]
    address,_,port=bind.rpartition(":")
    if not port.isdecimal() or not 1<=int(port)<=65535 or env.get("STEP_UI_PUBLISHED_HTTPS")!=bind:
        sys.exit("Verify the published HTTPS port.")
    for mapping in ui.get("ports",[]):
        if str(mapping.get("published"))!=port or mapping.get("host_ip","").strip("[]")!=address.strip("[]"):
            sys.exit("Use the configured HTTPS binding on the UI.")
    try:
        ip=ipaddress.ip_address(host)
    except ValueError:
        ip=None
        if not host or len(host)>253 or all(x.isdigit() or x=="." for x in host) or any(
                not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?",label) for label in host.split(".")):
            sys.exit("Set STEP_UI_HOST to a DNS name or IP without port.")
    if ip and (ip.is_multicast or ip.is_unspecified):
        sys.exit("Choose a reachable HTTPS address.")
    local=address.strip("[]") in ("127.0.0.1","::1")
    if (local and init.get("STEP_UI_LAN_REQUESTED")=="1") or (not local and init.get("STEP_UI_LOOPBACK_REQUESTED")=="1"):
        sys.exit("Correct STEP_UI_HTTPS_BIND before changing interfaces.")
    if not local and (host.lower()=="localhost" or host.lower().endswith(".localhost") or host.startswith("127.") or host in ("::1","0.0.0.0")):
        sys.exit("Choose a LAN hostname for the selected binding.")
    if env.get("STEP_UI_ORIGIN_EXPLICIT"):
        origin=urlsplit(env["STEP_UI_ORIGIN"])
        if origin.scheme!="https" or origin.hostname!=host.lower() or (origin.port or 443)!=int(port) or origin.path or origin.query or origin.fragment or origin.username:
            sys.exit("Match the HTTPS origin, hostname and published port.")
    present=volume_exists(storage[1]) if storage[0]=="volume" else Path(storage[1]).is_dir()
    first=phase in ("new","preview-new") or (not saved.get("storage") and not env.get("STEP_UI_SOURCE") and
        (saved.get("mode")=="off"))
    if phase=="switch" and (first or saved.get("mode")=="off" or not saved):
        sys.exit("Complete a full HTTPS start before replacing the UI.")
    if not present and not first:
        sys.exit("Restore missing HTTPS storage including mode and leaf.")
    image=verified_id("ui","step-ui") if PACKAGED else ui["image"]
    run=["docker","run","--rm","--network","none","--pull","never","--read-only","--log-driver","none","--user",ui["user"]]
    previous=None
    probe=[*run,"--mount",f"type={storage[0]},source={storage[1]},target=/managed,readonly",image]
    resume=False
    if present:
        # Probe a stopped first initialization using init-tls's identity. mkdir
        # can precede chown. Never accept this state for an existing TLS record.
        resume = first and phase in ("start","reserve") and mode in ("auto","step-ca")
        if resume:
            result=subprocess.check_output([*run[:-1],"0:0",*probe[len(run):],
                "sh","-ec", """
                cd /managed
                test ! -L mode
                if test -e mode; then echo existing; exit; fi
                entries=$(find . -mindepth 1 -maxdepth 1 -print)
                test "$entries" = ./leaf && test ! -L leaf && test -d leaf || exit 1
                files=$(find leaf -mindepth 1 -maxdepth 1 -print)
                test -z "$files"
                echo interrupted
                """],text=True).strip()
            if result=="interrupted":
                present=False
    if present:
        previous=subprocess.check_output([*probe,"sh","-ec",
            'test ! -L /managed/mode; cat /managed/mode'],text=True).strip()
        if previous not in ("files","step-ca") or (not saved.get("switch") and saved.get("last") and previous!=saved["last"]):
            sys.exit("Restore the saved HTTPS mode.")
        if previous=="step-ca" and not saved.get("switch"):
            subprocess.run([*run,"--mount",f"type={storage[0]},source={storage[1]},target=/managed,readonly",image,
                "sh","-ec","test -s /managed/leaf/site.pem && test -s /managed/leaf/root.crt"],check=True)
    names=[init.get("STEP_UI_TLS_"+k+"_FILE") for k in ("CERT","KEY")]
    if any(names) and not all(names):
        sys.exit("Set both TLS filenames relative to tls/.")
    cert,key=names if all(names) else ("cert.pem","privkey.pem")
    if mode=="auto":
        mode="files" if previous=="files" or any(names) or any(os.path.lexists(Path(supplied[1])/n) for n in (cert,key)) else "step-ca"
        if mode=="step-ca" and not local:
            sys.exit("Select step-ca explicitly for LAN or supply both files.")
    if mode=="files":
        if resume and not present:
            sys.exit("Restore the interrupted managed TLS initialization.")
        subprocess.run([*run,"--mount",f"type=bind,source={supplied[1]},target=/supplied,readonly",
            "-e","STEP_UI_TLS_HOST="+host,"-e","STEP_UI_TLS_CERT_FILE="+cert,"-e","STEP_UI_TLS_KEY_FILE="+key,
            image,"step-ui","check-tls"],check=True)
    if env.get("STEP_UI_SOURCE") and mode!=previous:
        sys.exit("Keep the original TLS mode during migration.")
    if previous=="files" and mode=="step-ca" and init["STEP_UI_TLS_MODE"]!="step-ca":
        sys.exit("Restore both supplied files or explicitly select step-ca.")
    transition(model,saved,previous,mode,storage,supplied,host,bind,cert,key,probe,phase)
    if phase=="record":
        if previous!=mode:
            sys.exit("Unexpected active TLS mode.")
        model["tls_commit"]=dict(project=model["name"],mode=mode,storage=list(storage),last=mode)
    return not present


def volume_exists(name):
    return name in subprocess.check_output(["docker","volume","ls","-q","--filter","name=^"+re.escape(name)+"$"],text=True).splitlines()


def remember(record):
    with tempfile.NamedTemporaryFile(dir=".",mode="w",delete=False) as f:
        json.dump(record,f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,TLS_RECORD)
    if os.name=="posix":
        fd=os.open(".",os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


# Replaced with a literal mapping by the offline packager.
PACKAGED = None
PACKAGED_HASH = None
# Replaced with the digest of the delivered file manifest by the offline packager.
FILES_HASH = None


def delivered_files():
    """Authenticate the Compose files, scripts and image data we deliver."""
    if FILES_HASH is None:
        return
    for item in ("files.json","images.json","scripts","docs","scripts/preflight.py"):
        if Path(item).is_symlink():
            sys.exit("Linked package path: "+item)
    raw = Path("files.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != FILES_HASH:
        sys.exit("Delivered package files changed")
    original_mapping()
    for name, digest in json.loads(raw)["files"].items():
        path = Path(name)
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            sys.exit("Delivered package file changed: " + name)


def original_mapping():
    raw = Path("images.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != PACKAGED_HASH:
        sys.exit("Original package mapping changed")
    mapping = json.loads(raw)
    if mapping["compat"]["version"] != Path("VERSION").read_text().strip():
        sys.exit("Original package version changed")
    return mapping


def issuer(services):
    lock = json.loads(Path(__file__).with_name("issuer.json").read_text())
    ref = services["step-ca"]["image"]
    arch = original_mapping()["compat"]["arch"] if PACKAGED else services["step-ca"].get("platform", "linux/"+subprocess.check_output(
        ["docker","version","--format","{{.Server.Arch}}"],text=True).strip()).split("/")[1]
    expected = lock[arch]
    if ref not in ("smallstep/step-ca:0.31.0@"+lock["index"], "smallstep/step-ca@"+expected["manifest"]) or services["init-ca"]["image"] != ref:
        sys.exit("Use the pinned official Step CA.")
    image, = json.loads(subprocess.check_output(["docker","image","inspect","--platform","linux/"+arch,ref]))
    if image["Architecture"] != arch or image["RootFS"]["Layers"] != expected["layers"]:
        sys.exit("Official Step CA layers changed.")
    print("Local CA: official smallstep/step-ca 0.31.0 from Docker Hub, index "+lock["index"]
          +", "+arch+" manifest "+expected["manifest"],file=sys.stderr,flush=True)
    return verified_id("ca","step-ca",(ref,expected["config"]),arch)


def packaged_refs(services):
    """Check all services before fetching anything, including both CA roles."""
    arch = original_mapping()["compat"]["arch"]
    if "@sha256:" in PACKAGED["ui"][0]:
        server = subprocess.check_output(["docker","version","--format","{{.Server.Arch}}"],text=True).strip()
        if server != arch and not all(s.get("platform")=="linux/"+arch for s in services.values()):
            sys.exit("Wrong installer architecture.")
    roles = {"step-ui": "ui", "step-ca": "ca", "init-ca": "ca", "init-data": "ui",
             "init-tls": "ui"}
    required = {"step-ui"}
    if "step-ca" in services:
        required.update(("init-data", "init-ca", "step-ca"))
    if "init-tls" in services:
        required.add("init-tls")
    if set(services) != required:
        sys.exit("Package service set mismatch.")
    refs = {}
    for service, options in services.items():
        if options.get("platform","linux/"+arch)!="linux/"+arch:
            sys.exit("Package platform mismatch.")
        if roles[service] == "ca":
            lock = json.loads(Path(__file__).with_name("issuer.json").read_text())
            ref = "smallstep/step-ca:0.31.0@"+lock["index"]
            if "@sha256:" not in PACKAGED["ui"][0] and options.get("image")=="smallstep/step-ca@"+lock[arch]["manifest"]:
                ref = options["image"]
        else:
            ref = PACKAGED[roles[service]][0]
        if options.get("image") != ref or "build" in options:
            sys.exit("Package image mismatch for " + service)
        refs[ref] = arch
    return refs


def verified_images(services):
    if PACKAGED is not None:
        packaged_refs(services)
        verified_id("ui","step-ui")
    if "step-ca" in services:
        issuer(services)


def fetch(services, compose):
    if PACKAGED is None:
        compose("pull")
        return
    if "@sha256:" not in PACKAGED["ui"][0]:
        sys.exit("Offline package. Load verified media.")
    for ref,arch in packaged_refs(services).items():
        subprocess.run(["docker","pull","--platform","linux/"+arch,ref],check=True)
    verified_images(services)


def layer_digest(stream):
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


_verified = set()

def verified_id(role, service, binding=None, arch=None):
    ref, expected = binding if binding is not None else PACKAGED[role]
    if role=="ui" and "@sha256:" in ref:
        arch = original_mapping()["compat"]["arch"]
    # Pin the local object before export. A subsequent tag move must not
    # redirect a read-only inventory probe to a different helper.
    image = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", ref],
        text=True, stderr=subprocess.DEVNULL, timeout=30).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        sys.exit("Cannot identify package image for " + service)
    key = image, expected, arch
    if key in _verified:
        return image
    with tempfile.TemporaryFile() as output:
        subprocess.run(["docker", "image", "save", *(["--platform","linux/"+arch] if arch else []), image], stdout=output,
                       stderr=subprocess.DEVNULL, timeout=120, check=True)
        output.seek(0)
        with tarfile.open(fileobj=output) as archive:
            row, = json.load(archive.extractfile("manifest.json"))
            config = archive.extractfile(row["Config"]).read()
            actual = hashlib.sha256(config).hexdigest()
            if "sha256:" + actual != expected:
                sys.exit("Package image content changed for " + service)
            for name, digest in zip(row["Layers"], json.loads(config)["rootfs"]["diff_ids"], strict=True):
                layer = archive.extractfile(name)
                if layer.peek(2).startswith(b"\x1f\x8b"):
                    layer = gzip.GzipFile(fileobj=layer)
                if "sha256:"+layer_digest(layer) != digest:
                    sys.exit("Package image layer changed for "+service)
    _verified.add(key)
    return image


def maintenance(model, files, action):
    ui = model["services"]["step-ui"]
    env = ui["environment"]
    if env.get("STEP_UI_PROJECT") != model["name"]:
        sys.exit("Verify the original Compose project name.")
    data = mount(model, "step-ui", "/app/data")
    if PENDING.exists():
        sys.exit("Incomplete installation. Keep writes stopped and verify the complete set.")
    if "step-ca" in model["services"]:
        kind, state = mount(model, "step-ca", "/home/step")
        if kind == "volume":
            subprocess.run(["docker", "volume", "inspect", state], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif not Path(state).is_dir():
            sys.exit("Restore the missing issuer storage.")
    if not env.get("STEP_UI_SOURCE") and not inventory_exists(data, model):
        sys.exit("Restore the stopped inventory before maintenance.")
    if subprocess.check_output(["docker", "ps", "-q", "--filter", "volume=" + data[1]]).strip():
        sys.exit("Stop all processes using the inventory before maintenance.")
    backups = set()
    for item in ui["volumes"]:
        kind, src = mount(model, "step-ui", item["target"])
        if kind == "volume":
            subprocess.run(["docker", "volume", "inspect", src], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif not Path(src).exists():
            sys.exit("Restore missing mounts before maintenance.")
        if item["target"] in ("/source", "/backup", "/backup-keys","/backup-tls","/backup-supplied"):
            if subprocess.check_output(["docker", "ps", "-q", "--filter", "volume=" + src]).strip():
                sys.exit("Stop all processes using the source or backup.")
            if not item.get("read_only") or (kind, src) == data:
                sys.exit("Use a separate read-only backup.")
            backups.add(item["target"])
    if env.get("STEP_UI_SOURCE") and not {"/source", "/backup"} <= backups:
        sys.exit("Mount separate stopped copies read-only at /source and /backup.")
    if env.get("STEP_UI_SOURCE") and env.get("STEP_UI_TLS_DIR"):
        if "/backup-tls" not in backups or overlaps(mount(model,"step-ui","/managed"),mount(model,"step-ui","/backup-tls")):
            sys.exit("Restore a separate read-only TLS copy at /backup-tls.")
        if "/backup-supplied" in backups and overlaps(mount(model,"step-ui","/supplied"),mount(model,"step-ui","/backup-supplied")):
            sys.exit("Restore an independent read-only copy of the supplied pair.")
    if action == "migrate" and not env.get("STEP_UI_SOURCE"):
        sys.exit("Set the exact STEP_UI_SOURCE before migration.")
    if env.get("STEP_UI_SOURCE") and env.get("SETTINGS_KEY_FILE") and "/backup-keys" not in backups:
        sys.exit("Mount the external key backup read-only at /backup-keys.")
    verified_images(model["services"])
    if model.pop("first_tls",False):
        # A run -v override still materializes every declared Compose volume.
        # Render only the stopped HTTP inventory probe. No managed volume exists yet.
        ui.pop("depends_on",None)
        ui.pop("ports",None)
        ui["environment"]["STEP_UI_TLS_DIR"]=""
        ui["volumes"]=[m for m in ui["volumes"] if m["target"]!="/supplied"]
        model["services"]={"step-ui":ui}
        used={m["source"] for m in ui["volumes"] if m["type"]=="volume"}
        model["volumes"]={k:v for k,v in model.get("volumes",{}).items() if k in used}
        command=["docker","compose","-p",model["name"],"-f","-","run","--rm","--no-deps","--pull","never","-T","step-ui","step-ui",action]
        subprocess.run(command,input=json.dumps(model).replace("$","$$"),text=True,check=True)
        return
    recovery=["-e","STEP_UI_RESUME_BEFORE_SIGN=1"] if action=="doctor" and model.get("recover_before_sign") else []
    result = subprocess.run(["docker", "compose", *files, "run", "--rm", "--no-deps",
                             "--pull", "never", "-T", *recovery, "step-ui", "step-ui", action])
    if result.returncode:
        sys.exit(result.returncode)


def auto_override(directory):
    # Compose 5 selects the first existing override independently of the base name.
    for stem in ("compose", "docker-compose"):
        for suffix in ("yml", "yaml"):
            name = f"{stem}.override.{suffix}"
            if (directory / name).exists():
                return [name]
    return []


def legacy_default(*options):
    """Preserve the launcher's original base without overriding saved file lists."""
    delivered_files()
    if os.environ.get("COMPOSE_FILE"):
        return []
    if len(options)%2 or any(key not in ("-p","--project-name","--env-file","--profile","--project-directory")
                             for key in options[::2]):
        sys.exit("Invalid diagnostic options.")
    output = subprocess.check_output(
        ["docker", "compose", *options, "-f", "docker-compose.yml", "config", "--environment"],
        text=True, stderr=subprocess.DEVNULL)
    if any(line.startswith("COMPOSE_FILE=") and line != "COMPOSE_FILE=" for line in output.splitlines()):
        return []
    return ["docker-compose.yml", *auto_override(Path.cwd())]


def check(files, phase="check"):
    delivered_files()

    def compose(*args):
        return subprocess.check_output(["docker", "compose", *files, *args], text=True,
                                       stderr=subprocess.DEVNULL)

    reject(LEGACY.intersection(os.environ))
    try:
        keys = {line.partition("=")[0] for line in compose("config", "--environment").splitlines()}
        reject(keys & LEGACY)
        model = json.loads(compose("config", "--no-consistency", "--format", "json"))
        services = model["services"]
        reject(set(services) & {"backend", "frontend"})
        live = set(compose("ps", "-a", "--orphans", "--format", "{{.Service}}").split())
        reject(live & {"backend", "frontend"})
        for service in services.values():
            reject(LEGACY.intersection(service.get("environment") or {}))
        ui = services["step-ui"]
        env = ui["environment"]
        reject({key for key in ("STEP_UI_LEGACY", "STEP_UI_RETIRED_API_TOKEN") if env.get(key)})
        separation(model)
        if phase in ("reserve","start","new","preview-new","switch","doctor","migrate"):
            secure = "init-tls" in services
            mode = env.get("STEP_UI_TLS_MODE","off")
            if (secure and mode not in ("auto","files","step-ca")) or (not secure and mode not in ("off","auto")):
                sys.exit("Run configure to align STEP_UI_TLS_MODE with the HTTPS Compose file.")
            if any(port["target"] != (8443 if secure else 8080) for port in ui.get("ports", [])):
                sys.exit("Unexpected UI port")
        if len(ui.get("ports", [])) > 1:
            sys.exit("Remove extra step-ui ports before starting. No services were changed.")
        if phase in ("reserve", "start", "preview-new", "new") and env.get("STEP_UI_SOURCE"):
            sys.exit("Use doctor and migrate on a copy. Remove the migration override before up.")
        if phase in ("start", "reserve", "new", "preview-new", "switch","doctor","migrate","record"):
            verified_images(services)
            compose("config", "--quiet")
            first_tls=tls_files(model,phase,live)
            if first_tls and phase in ("start","reserve"):
                ui["volumes"]=[m for m in ui["volumes"] if m["target"]!="/managed"]
                model["first_tls"]=True
        if phase != "legacy":
            pairing(model, live, compose, phase, files)
        if phase=="fetch":
            fetch(services, compose)
        if phase=="reserve" and "tls_intent" in model:
            remember(model["tls_intent"])
        if phase=="record":
            remember(model["tls_commit"])
        if phase in ("doctor", "migrate"):
            maintenance(model, files, phase)
    except (subprocess.SubprocessError, tarfile.TarError, KeyError, ValueError, StopIteration, OSError):
        sys.exit("Cannot verify Compose services and inventory. Check Docker, overrides and "
                 "legacy frontend/backend settings in docs/migration.md. Keep any pending reservation.")


if __name__ == "__main__":
    if sys.argv[1] == "legacy-default":
        try:
            names = legacy_default(*sys.argv[2:])
            print(" ".join("-f "+name for name in names) or "saved")
        except (OSError, subprocess.SubprocessError):
            sys.exit("Cannot resolve the original Compose file selection.")
    else:
        check(sys.argv[2:], sys.argv[1])
