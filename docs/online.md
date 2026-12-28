# Compose options

Use [compose.yml](../compose.yml) for a new panel and bundled CA. For an existing installation, start with the [3.x migration guide](migration.md).

## Remote browser

On another computer, localhost points to that computer. With SSH access, replace `user@docker-host` below with your login and host. Run this on the computer with the browser and leave the session open.

```sh
ssh -N -L 127.0.0.1:3000:127.0.0.1:3000 user@docker-host
```

Open http://localhost:3000 there. Keep both Docker bindings on loopback.

## Device trust

Open **Root CA** and select **Download certificate (.cer)**. Before installation, compare the downloaded public certificate’s **SHA-256 fingerprint** and the displayed value with the output of `docker compose exec step-ui ./main fingerprint` on the trusted Docker host or with the value from your CA administrator. Only if they match, follow the device instructions on **Root CA**. Remove test trust after the rehearsal.

## Updates

For a compatible update, [back up the stopped project and verify recovery](operations.md#update-only-the-application-and-roll-back). Change only the Step UI version in `x-ui` and run `docker compose up -d` with your existing selection. Preserve the CA pin, project name, files, volumes and hidden markers.

## I already have a CA

For a **new panel only**, save [external Compose](../samples/compose.external.yml) as `compose.yml` in a new private directory with a unique project name. Set `CA_URL` to the reachable HTTPS address, `CA_ROOT_FINGERPRINT` to the independently trusted root SHA-256 and `PROVISIONER_NAME` to the JWK name. [Mount the provisioner password](deployment.md#connect-an-existing-step-ca). Run `docker compose up -d`. Wait for `init-state` to exit successfully and `step-ui` to become healthy. [Create your administrator](administration.md#accounts-and-single-sign-on).

<a id="existing-installations"></a>

For an existing panel, [identify the source and verify the backup](migration.md) before choosing a replacement.
