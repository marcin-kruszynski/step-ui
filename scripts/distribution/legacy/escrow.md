## Root key escrow

**Legacy test kit only.** Never use this procedure on a standalone Compose installation or a 3.x source.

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
