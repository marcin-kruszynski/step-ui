# Operations and recovery

## Storage and backups

**Stopping and switching modes.** After a guided start, `./setup.sh down`
stops the selected stack and preserves its data. With explicit flags, use the
same flags to stop it. The bundled CA uses its own UI inventory and administrator
account. A verified, unexpired managed pair and a pinned cached root permit restart during an issuer outage. A changed live identity blocks startup. Check ca_available separately from /readyz. Keep .step-ui-transport with .step-ui-inventory. A site.pem.pending file blocks another signature until the operator reconciles the CA journal. After a stop, use `docker compose start step-ca` with the original files. After down, verify the existing CA volumes and image first, then use `docker compose up -d --no-deps --no-build --pull never step-ca` with those files. Missing storage requires restoration before Compose runs. Stop the panel before doctor, up or configure. The external-CA mode continues to use `./data`.

**Persistence and backup.** Keep the same Compose project name across restarts.
Back up the matching `ca-state`, `ca-ui-data` and `ca-client` project volumes
with the stack stopped. They hold the intermediate issuer key, its password and
the issuance database, the UI database, and the UI provisioner connection,
respectively. Protect the backup
because the CA state includes the passwords required for unattended startup.
The root private key is not in these volumes; back it up separately as described
under [Root key escrow](#root-key-escrow). Restore
the volumes together. For managed HTTPS, also protect the `proxy-certs` volume,
which holds the UI server's private key. **`down -v` deletes the bundled PKI and inventory.**

In external-CA mode the database stays in `./data/certs.db`. Prepare a new data
directory for the backend's UID and GID (1000 by default). For an existing
directory owned by another user, set `STEP_UI_UID` and `STEP_UI_GID` to
the IDs that have write access. Back up the database before upgrading.

Keep `.step-ui-inventory.pending` or `.step-ui-inventory` with the installation.
The launcher reserves the selected mounts before starting services. An interrupted reservation blocks automatic retries. Preserve the partial installation, verify the cause and restore a complete verified set. Never delete the reservation to initialize again. An unopened bundled inventory carries a matching bootstrap ID.
Once SQLite has opened, restore missing data from backup. Preserve hidden
files and directories in the inventory when making a copy.
The launcher records a digest of the project, storage and CA selection across `down`.
Use a separate installation directory and project for a different CA.
Restore the original files and volumes if a check fails. Direct Compose
and raw Compose commands bypass some launcher protections.

Copy `.step-ui-inventory`, `.env`, supplied TLS files and any separately mounted secrets to protected backup storage. Keep `settings.key` with the database to preserve encrypted alert and SSO credentials.

## Root key escrow

The bundled CA keeps its root private key and that key's own password in a
separate project volume, `ca-root-key`. Only the one-shot initializer mounts
it, at `/escrow`. The running CA, the panel and their ordinary data copies
(`ca-state`, `ca-client`, `ca-ui-data`, `proxy-certs`, `./data`) never mount
it, and the published state carries only the public root certificate and the
intermediate issuer. Both escrow files are owned by root with mode `0400`.

**Separate protection.** Back the escrow up on its own, offline, and never
together with the ordinary volumes, a report, a log or a package. With the
stack stopped, copy it to protected storage using the same pinned official CA
image:

```sh
docker run --rm --network none --user 0 \
  -v <project>_ca-root-key:/escrow:ro -v "$PWD/escrow:/backup" <pinned-ca-image> \
  sh -ec 'cd /escrow && tar -cf /backup/root-key.tar root_ca_key root_ca_key-password'
```

Keep that directory private and verify the archive before relying on it. Every
read must succeed and produce a non-empty result:

```sh
docker run --rm --network none --user 0 -v "$PWD/escrow:/backup:ro" <pinned-ca-image> sh -ec '
  mkdir /tmp/restored
  tar -C /tmp/restored -xf /backup/root-key.tar
  test -s /tmp/restored/root_ca_key && test -s /tmp/restored/root_ca_key-password
  step crypto key public /tmp/restored/root_ca_key \
    --password-file /tmp/restored/root_ca_key-password > /tmp/restored.pub
  test -s /tmp/restored.pub
  sha256sum /tmp/restored.pub'
```

**Verification.** The escrowed key must belong to the published root. The
check is offline: with the stack stopped it reads both volumes read-only in a
helper container, needs no running CA and prints only digests of public
material. Every read must succeed and produce a non-empty result, and both
public parts must be identical.

```sh
docker run --rm --network none --user 0 \
  -v <project>_ca-root-key:/escrow:ro -v <project>_ca-state:/state:ro <pinned-ca-image> \
  sh -ec 'step crypto key public /escrow/root_ca_key --password-file /escrow/root_ca_key-password > /tmp/escrow.pub
          test -s /tmp/escrow.pub
          step crypto key public /state/pki/certs/root_ca.crt > /tmp/root.pub
          test -s /tmp/root.pub
          cmp -s /tmp/escrow.pub /tmp/root.pub || { echo "Escrow does not match the published root" >&2; exit 1; }
          sha256sum /tmp/escrow.pub /tmp/root.pub'
```

**Recovery.** Restore the escrow volume from that separate backup before
starting the stack. An empty escrow does not stop issuance; the initializer
reports it on stderr because the CA can no longer sign a new intermediate. A
restored escrow that does not match the published root, or an escrow missing
its password, stops the start without changing anything. To sign a new
intermediate, stop the CA, use the escrowed key and its own password with the
`step` CLI from the pinned image, publish the result into `ca-state` and verify
the fingerprint before starting again. Never copy the root key back into
`ca-state`.

**Older installations.** A state that still holds `secrets/root_ca_key` stops
the start and stays unchanged. Move it deliberately, with the stack stopped.
Removing the original is admissible only after every step below succeeded: an
empty destination volume, a verified separate backup, and an offline read of
the original, the escrow, the restored copy and the published root that shows
identical public keys. Never delete the original after a failed copy or a
failed password change. The application never removes the original by itself.

1. Keep the original in place and write a re-encrypted copy into an **empty**
   escrow volume with its own password. `--out` writes a new file, so the
   command needs no terminal and overwrites nothing; it refuses an escrow that
   already holds material:

   ```sh
   docker run --rm --network none --user 0 \
     -v <project>_ca-state:/state:ro -v <project>_ca-root-key:/escrow <pinned-ca-image> sh -ec '
       test -z "$(ls -A /escrow)" || { echo "Escrow volume is not empty" >&2; exit 1; }
       step crypto rand 64 --format hex > /escrow/root_ca_key-password
       chmod 0400 /escrow/root_ca_key-password
       step crypto change-pass /state/pki/secrets/root_ca_key \
         --password-file /state/pki/secrets/ca-password \
         --new-password-file /escrow/root_ca_key-password \
         --out /escrow/root_ca_key
       chmod 0400 /escrow/root_ca_key
       test -s /escrow/root_ca_key && test -s /escrow/root_ca_key-password'
   ```

2. Back the new escrow up separately, as described under **Separate
   protection**, and verify that backup before continuing. The restored copy
   must open with its own password and print a non-empty public key:

   ```sh
   mkdir -m 700 escrow
   docker run --rm --network none --user 0 \
     -v <project>_ca-root-key:/escrow:ro -v "$PWD/escrow:/backup" <pinned-ca-image> \
     sh -ec 'cd /escrow && tar -cf /backup/root-key.tar root_ca_key root_ca_key-password'
   ```

   ```sh
   docker run --rm --network none --user 0 -v "$PWD/escrow:/backup:ro" <pinned-ca-image> sh -ec '
     mkdir /tmp/restored
     tar -C /tmp/restored -xf /backup/root-key.tar
     test -s /tmp/restored/root_ca_key && test -s /tmp/restored/root_ca_key-password
     step crypto key public /tmp/restored/root_ca_key \
       --password-file /tmp/restored/root_ca_key-password > /tmp/restored.pub
     test -s /tmp/restored.pub
     sha256sum /tmp/restored.pub'
   ```

3. Verify every copy offline. The read of **both volumes is read-only**, every
   read must succeed and produce a non-empty result, and the public parts of
   the original, the escrow, the restored copy and the published root must be
   identical:

   ```sh
   docker run --rm --network none --user 0 \
     -v <project>_ca-state:/state:ro -v <project>_ca-root-key:/escrow:ro \
     -v "$PWD/escrow:/backup:ro" <pinned-ca-image> sh -ec '
       mkdir /tmp/restored
       tar -C /tmp/restored -xf /backup/root-key.tar
       test -s /tmp/restored/root_ca_key && test -s /tmp/restored/root_ca_key-password
       step crypto key public /state/pki/secrets/root_ca_key \
         --password-file /state/pki/secrets/ca-password > /tmp/original.pub
       test -s /tmp/original.pub
       step crypto key public /escrow/root_ca_key \
         --password-file /escrow/root_ca_key-password > /tmp/escrow.pub
       test -s /tmp/escrow.pub
       step crypto key public /tmp/restored/root_ca_key \
         --password-file /tmp/restored/root_ca_key-password > /tmp/restored.pub
       test -s /tmp/restored.pub
       step crypto key public /state/pki/certs/root_ca.crt > /tmp/root.pub
       test -s /tmp/root.pub
       cmp -s /tmp/original.pub /tmp/escrow.pub || { echo "Escrow does not match the original key" >&2; exit 1; }
       cmp -s /tmp/original.pub /tmp/restored.pub || { echo "Backup does not match the original key" >&2; exit 1; }
       cmp -s /tmp/original.pub /tmp/root.pub || { echo "Original key does not match the published root" >&2; exit 1; }
       sha256sum /tmp/original.pub /tmp/escrow.pub /tmp/restored.pub /tmp/root.pub'
   ```

4. Only after steps 1 to 3 succeeded, remove the original. The same command
   requires the verified backup again, repeats every comparison and removes
   nothing when any check fails:

   ```sh
   docker run --rm --network none --user 0 \
     -v <project>_ca-state:/state -v <project>_ca-root-key:/escrow:ro \
     -v "$PWD/escrow:/backup:ro" <pinned-ca-image> sh -ec '
       mkdir /tmp/restored
       tar -C /tmp/restored -xf /backup/root-key.tar
       test -s /tmp/restored/root_ca_key && test -s /tmp/restored/root_ca_key-password
       step crypto key public /state/pki/secrets/root_ca_key \
         --password-file /state/pki/secrets/ca-password > /tmp/original.pub
       test -s /tmp/original.pub
       step crypto key public /escrow/root_ca_key \
         --password-file /escrow/root_ca_key-password > /tmp/escrow.pub
       test -s /tmp/escrow.pub
       step crypto key public /tmp/restored/root_ca_key \
         --password-file /tmp/restored/root_ca_key-password > /tmp/restored.pub
       test -s /tmp/restored.pub
       step crypto key public /state/pki/certs/root_ca.crt > /tmp/root.pub
       test -s /tmp/root.pub
       cmp -s /tmp/original.pub /tmp/escrow.pub || { echo "Escrow does not match the original key" >&2; exit 1; }
       cmp -s /tmp/original.pub /tmp/restored.pub || { echo "Backup does not match the original key" >&2; exit 1; }
       cmp -s /tmp/original.pub /tmp/root.pub || { echo "Original key does not match the published root" >&2; exit 1; }
       rm /state/pki/secrets/root_ca_key'
   ```

Then start the stack. The intermediate issuer keeps its own password in
`ca-state` and is not affected.

## Recover an administrator account

With step-ui healthy, to recover access to an existing account, run
`docker compose exec step-ui ./main admin reset-password` with the same
Compose files used to start the stack. Append the username if there are multiple
local administrators. Resetting the password invalidates the
account's existing sessions.

## Update only the application and roll back

Use this procedure only between compatible single-image builds. Keep the same project, Compose files, CA and origin. Save the original image ID, configuration, CA fingerprint and a known record ID and serial. Save open bundles first. A browser tab can retain its download across a server restart, but closing or reloading it loses that copy. Server-side terminal links expire after five minutes, one use or process exit.

```sh
docker compose stop step-ui
docker compose ps -a
```

Wait for the process to exit before copying the whole inventory, including settings.key, journals and any separate settings key. Protect the backup. Check that the selected volume is the original one. Keep the CA running. Set STEP_UI_IMAGE to the prepared local build B and run

```sh
docker compose up -d --no-deps --no-build --pull never step-ui
docker compose ps
./setup.sh fingerprint
```

Check /readyz, sign in through the public address, compare the footer and /api/version and check the original record and CA. Compose allows 85 seconds before forced termination. At 70 seconds the server closes remaining HTTP connections and waits for handlers and workers. A blocked worker may still require forced termination. After interruption check Inventory → Operations and the actual CA before retrying. Never assume a lost reply means no signature.

If verification fails, stop step-ui and keep all writers stopped. Before starting A, compare the saved inventory and the stopped current inventory with the independent issuer and access records. Check signatures, revocations, pending operations, users, roles, sessions, SSO groups and policy changes since the backup. A matching CA fingerprint alone cannot establish that the state is unchanged. If anything differs, evidence is missing or an operation is unresolved, keep the service stopped and reconcile with the live issuer and access administrator. Never restore revoked access or rewind the CA. Prefer rolling back just the compatible UI image against the current inventory.

Only after verifying unchanged state, restore the saved inventory into a separate private directory or volume. Use an extra Compose file mapping this copy to /app/data and set STEP_UI_IMAGE back to A. Verify that the copy contains the backed-up database, key and journals and matches the live CA fingerprint. For this isolated recovery only, use direct Compose with the original files and the copy override last, for example `docker compose -f docker-compose.yml -f docker-compose.ca.yml -f restore.yml up -d --no-deps --no-build --pull never --wait step-ui` for bundled HTTP. Do not remove the launcher's binding or use the launcher to switch to an empty volume. Confirm login and the original record. Keep the newer database for reconciliation. Never rewind the CA or run two application writers against one inventory.

## Troubleshooting

### Managed HTTPS does not start

Run `./setup.sh logs` with the same mode flags used at startup. The
`init-tls` output identifies an incomplete PEM pair or a LAN binding with
a loopback hostname. For a first Step CA certificate, the backend must reach
`CA_URL`, verify the configured fingerprint and issue for the requested
name or IP using the selected provisioner. If the panel opens with a browser
trust warning, check the address and import the verified public CA root as
described under [Native HTTPS](deployment.md#native-https).

### Error: 'step ca token' requires the '--root' flag

This error means the `CA_ROOT_FINGERPRINT` is missing or incorrect in your `.env` file. Follow the [external CA setup](deployment.md#connect-an-existing-step-ca) to obtain and set the correct fingerprint.

### Error: connection refused

- Verify your Step-CA is running and accessible at the configured `CA_URL`
- Check that the CA_URL is correct in your `.env` file
- Ensure there are no firewall rules blocking access

### Error: unauthorized

- Verify your provisioner name and password are correct
- Ensure the provisioner exists on your Step-CA server
- Check the provisioner hasn't been disabled
