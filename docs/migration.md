# Upgrade from 3.x

**Stock 3.3.0 → 4.0.1 is a direct upgrade.** Use one replacement file for your existing CA and transport. The fresh installation files can create a different CA or inventory. Never use them for an upgrade.

## Check the source

The automatic Compose path below covers **3.3.0**. The offline schema checks also recognize official 3.0.0, 3.1.0, 3.1.1 and 3.2.0 databases. The first three share a schema. The separate historical tests use isolated copies and explicit migration inputs. They do not establish an automatic Compose upgrade for those versions.

For an earlier release, a [fork](https://github.com/marcin-kruszynski/step-ui/issues/4), a modified database, a custom proxy or uncertain storage, stop here. Verify the exact source from its images, map all mounts and arrange a separate migration rehearsal. Never invent missing signing history. [Check historical CA evidence](signing-operations.md#historical-ca-evidence).

## Before downtime

1. On the Docker host, stay in the original directory. Recover the exact project name and ordered file list, including any `-p`, `-f`, `COMPOSE_FILE`, environment file and site overrides. Compare these with the running backend labels. Use the same selection for every old command. For example, when the original selection is already in the environment or `.env`, run in Bash

   ```bash
   old=(docker compose)
   "${old[@]}" ps -a
   "${old[@]}" config --services
   "${old[@]}" config --volumes
   backend=$("${old[@]}" ps -q backend) &&
   project=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$backend") &&
   docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}{{range .Mounts}}{{println}}{{.Source}} -> {{.Destination}}{{end}}' "$backend"
   ```

   If you used explicit options, set `old` accordingly **before** these checks. For example, `old=(docker compose -p myproject -f docker-compose.yml -f docker-compose.ca.yml)` is the stock bundled HTTP selection with project name `myproject`. Stop on any discrepancy. Inspect rendered configuration privately. It can contain secrets.
2. Identify bundled `step-ca` and `ca-ui-data` or an independent CA and `./data`. Record the original UI and CA addresses, HTTP or HTTPS, ports, bind addresses, UID/GID, image IDs, trusted root SHA-256 from the issuer, a known Inventory ID and its full decimal serial. Check that record against the CA. Verify local administrator login, roles, saved settings and the registered OIDC callback. Resolve [pending operations](signing-operations.md) and collect outstanding downloads.
3. Restrict access and stop all writers, scheduled jobs and retries. Keep any external issuer under coordinated change control. Rehearse with disposable data and private test services only.

## Stop and verify a full backup

```bash
test -n "$project" && "${old[@]}" down &&
docker ps --filter "label=com.docker.compose.project=$project"
```

Confirm all old services stopped. Keep every volume. Take a consistent offline snapshot of the entire project including hidden markers, `.env`, original files, overrides, old images, secrets, SQLite sidecars, `settings.key` or the external `SETTINGS_KEY_FILE`, provisioner and OIDC files. Include all of the following that apply.

- Bundled CA — `ca-ui-data`, `ca-client` and `ca-state`, including the CA database and keys. Protect `ca-state` as root key material. Preserve any separate `ca-root-key` offline.
- External CA — the entire `./data` directory and an independent issuer backup and activity record.
- HTTPS — `proxy-certs` with mode, leaf and pending files, `./tls`, private keys, chain, trust and any other supplied mounts.

Restore into empty isolated storage and compare contents, numeric owners, permissions and keys with the stopped originals. Keep a second protected offline copy. Stop if anything is missing. Never run two copies of one CA.

## Select one replacement

Choose **one row** based on the original project. Use the filename in that row in the prompt below. Do not combine files.

| Original CA | Panel transport | Filename |
| --- | --- | --- |
| Bundled | HTTP | [compose.bundled-existing.yml](../migration/3.3.0/compose.bundled-existing.yml) |
| Bundled | HTTPS | [compose.bundled-existing.https.yml](../migration/3.3.0/compose.bundled-existing.https.yml) |
| External | HTTP | [compose.existing.yml](../migration/3.3.0/compose.existing.yml) |
| External | HTTPS | [compose.existing.https.yml](../migration/3.3.0/compose.existing.https.yml) |

```bash
read -r -p 'Replacement filename: ' file
case "$file" in
  compose.bundled-existing.yml|compose.bundled-existing.https.yml|compose.existing.yml|compose.existing.https.yml)
    test ! -e "$file" && test ! -L "$file" &&
    curl -fsSL "https://raw.githubusercontent.com/marcin-kruszynski/step-ui/v4.0.1/migration/3.3.0/$file" -o "$file" ;;
  *) false ;;
esac
```

Stop on any error. Preserve the old configuration separately. In the working `.env` set `COMPOSE_FILE` to this filename alone and `COMPOSE_PROJECT_NAME` to the recorded name. Remove old file flags from automation. Keep all other required settings. Carry private mounts and networks into the selected file under `step-ui` with their original container paths, read-only for secrets. Keep the same UID/GID, CA URL, provisioner, fingerprint, browser origin and OIDC callback. One service now replaces frontend and backend. Move API clients to `/api` on the panel origin and retire old image, API port and API URL overrides.

For HTTPS retain the previous `auto`, `files` or `step-ca` mode, host, port and bindings. Step UI now serves TLS directly. Verify the same leaf serial and chain. For confirmed HTTP, old defaults `auto` and port 443 can remain. Missing TLS evidence can make those defaults ambiguous. If uncertain, stop and recover the original selection. Never remove markers, change to HTTP or regenerate keys to bypass a refusal.

```bash
export COMPOSE_FILE="$file" COMPOSE_PROJECT_NAME="$project"
current=(docker compose -p "${project:?}" -f "${file:?}")
"${current[@]}" config --services &&
"${current[@]}" config --images &&
"${current[@]}" config --volumes
```

Verify the selected mounts, addresses and project privately before starting. Expect Step UI 4.0.1 and only in bundled mode the separate pinned Step CA. No old frontend, backend or proxy should start.

## Import and verify

```bash
"${current[@]}" up -d &&
"${current[@]}" ps -a
```

Startup imports a copy into the `state` volume. The active inventory is under `current/store/data` and the stopped snapshot under `current/store/backup`. Bundled mode copies the CA into `issuer` and isolates root key material in `escrow`. The source inventory can acquire a hidden `.step-ui-link-*` directory. Keep it with the original storage. Preserve the untouched pre-start backup separately.

Wait for `init-ca` or `init-state` to exit with code 0 and all servers to become healthy. Use the **existing** login. Check administrator and Viewer access, OIDC, protected settings, alerts, archive, audit history, retained files, CA fingerprint and the original ID and full serial. Compare HTTPS trust and issuer activity. Restart with `"${current[@]}" restart --no-deps step-ui` and check again before reopening access. Do not issue a test certificate against a live CA.

## Refusal and return

Before removing containers, capture `"${current[@]}" logs` privately. Stop the new stack with `"${current[@]}" down`. Preserve its entire state and inspect the logs privately. Missing inventory, mismatched CA, unreadable keys or uncertain HTTPS require recovery of the matching stopped set.

**`no recorded issuer match`** means the external 3.3.0 database has no matching root fingerprint in `ca_settings` or the original `operation_authorities` record. A configured fingerprint alone cannot prove ownership. Verify the old issuer offline with its operator. Recover a previously bound matching backup or keep the installation stopped for individual recovery. Never edit the database, force import or create an operation to manufacture a binding.

Before any new activity, compare independent CA, access and signing records with the snapshot. If there is no divergence, restore the verified original files, environment, keys, volumes and images together into clean isolated storage with the original project name and paths. Restore the original shell selection too. Clear the replacement `COMPOSE_FILE` export if the old selection came from `.env`. With `old` set to the verified original command, run `"${old[@]}" up -d --no-build --pull never`. Recheck login, roles, issuer, TLS, inventory and audit before reopening. Never open migrated data in 3.x.

After any new operation, lost response, changed access or incomplete evidence, keep writes stopped. Preserve the latest CA, inventory and journal. Reconcile issuance, revocation and access changes by operation ID and full serial with the issuer and identity administrators. Never rewind the CA or repeat an uncertain signature.

## API auth token

For older 3.x installations, restrict network access to the panel and API before retiring shared tokens. Remove `API_AUTH_TOKEN`, `NEXT_PUBLIC_API_AUTH_TOKEN` and their `_FILE` variants from both services, exports, environment files and secret mounts. Retire shared Authorization headers and browser tickets. Preserve provisioner and settings secrets. Check direct API access is blocked from untrusted networks. CORS alone cannot do this.
