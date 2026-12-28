# Private configuration

## Connect an existing Step CA

Verify the trusted root fingerprint with the CA operator. Use an HTTPS address reachable from the container. Keep the provisioner password outside the project. In the [external panel file](../samples/compose.external.yml), add a read-only mount under `step-ui.volumes`. For example, append this list item with the same indentation as the other mounts.

```yaml
- type: bind
  source: /private/step-ui/provisioner
  target: /run/secrets/provisioner_password
  read_only: true
  bind: {create_host_path: false}
```

Set `PROVISIONER_PASSWORD_FILE=/run/secrets/provisioner_password` and leave `PROVISIONER_PASSWORD` unset. The original process UID must be able to read the private file. Keep `SETTINGS_KEY_FILE`, `OIDC_CA_FILE` and other private mounts at their configured container paths. Do not put secret values in commands or logs.

## Native HTTPS

For existing HTTPS preserve the original TLS mode, host, port, chain and keys as described in the [migration guide](migration.md). Keep loopback bindings for local HTTP. Use an [SSH tunnel](online.md#remote-browser) from another computer.
