# Step UI

Issue and renew TLS certificates for your homelab. Step UI manages the inventory. A separate **step-ca** signs certificates and connects to the panel automatically.

<a id="quick-start"></a>

## Quick start with Step CA

**Version 4.0.1-dev is a local preview.** Use only a new, isolated installation with disposable data. Version 4.0.0 was withdrawn. Skip any old `docker pull` instructions.

1. **Build and verify the image.** Check the [requirements and image verification steps](docs/online.md#prepare-the-local-image) first. On the Docker host, use a clean shell at the root of a clean Git checkout. Make sure the local image tag is unused.

   ```bash
   bash scripts/build.sh &&
   docker image inspect localhost/step-ui:4.0.1-dev --format '{{index .Config.Labels "org.opencontainers.image.version"}} {{index .Config.Labels "org.opencontainers.image.revision"}}'
   ```

   Stop if either command fails or the output differs from `4.0.1-dev` followed by the commit ID from `git rev-parse HEAD`.

2. **Start the project.** In the same shell, create a private directory with a unique name beside the checkout and copy only [compose.yml](compose.yml).

   ```sh
   project=$(mktemp -d ../step-ui-XXXXXXXXXX) &&
   cp compose.yml "$project/" &&
   cd "$project" &&
   docker compose up -d &&
   docker compose ps -a
   ```

   Stay in this directory. Repeat `docker compose ps -a` until `init-ca` exits with code 0 and both `step-ca` and `step-ui` are **healthy**.

3. **Create your administrator** in a private interactive terminal.

   ```sh
   docker compose exec step-ui ./main admin create
   ```

   Enter a username and a unique password of at least 12 characters.

4. **Sign in** at **http://localhost:3000** on the Docker host. Both ports are local. [Connect from another computer](docs/online.md#remote-browser).

5. <a id="your-first-certificate"></a>**Issue your first certificate.** Open **Issue Certificate** and enter `nas.home.arpa` in **Common Name (CN)**. Choose **CA default** and **PEM bundle**. Select **Issue Certificate**, then **Download Certificate Bundle**. Save the ZIP privately before leaving the page. It contains the private key.

[Install the certificate](docs/panel.md) · [Verify device trust](docs/online.md#device-trust) · [Renew](docs/certificates.md) · [Manage accounts](docs/administration.md)

[Back up](docs/operations.md#storage-and-backups) · [Update](docs/online.md#updates) · [Migrate from 3.3.0](docs/online.md#existing-installations) · [Use your own CA](docs/online.md#i-already-have-a-ca) · [KyleMercer fork](docs/migration.md#migrate-from-kylemercers-fork)

[Development](docs/development.md) · [Changelog](CHANGELOG.md) · MIT license
