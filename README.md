# Step UI

Issue and renew TLS certificates for your homelab. Step UI manages the inventory. A separate **step-ca** signs certificates and connects to the panel automatically.

<a id="quick-start"></a>

## Quick start with Step CA

**Version 4.0.1-dev is a local preview.** Use disposable data. [Build and verify the UI image](docs/online.md#prepare-the-local-image) on the Docker host first. Copy only [compose.yml](compose.yml) into a new private directory with a unique project name. Run there in a clean shell.

```sh
docker compose up -d
docker compose ps -a
```

Wait for `init-ca` to exit with code 0 and both `step-ca` and `step-ui` to be **healthy**. In a private interactive terminal, run

```sh
docker compose exec step-ui ./main admin create
```

Choose a username and a unique password of at least 12 characters. Open **http://localhost:3000** on the Docker host and select **Sign in**. Both ports are local. [Connect from another computer](docs/online.md#remote-browser).

## Your first certificate

Open **Issue Certificate** and enter `nas.home.arpa` in **Common Name (CN)**. Choose **CA default** and **PEM bundle**. Select **Issue Certificate**, then **Download Certificate Bundle**. Save the ZIP privately before leaving the page. It contains the private key.

[Install the certificate](docs/panel.md) · [Verify device trust](docs/online.md#device-trust) · [Renew](docs/certificates.md) · [Manage accounts](docs/administration.md)

[Back up](docs/operations.md#storage-and-backups) · [Update](docs/online.md#updates) · [Migrate from 3.3.0](docs/online.md#existing-installations) · [Use your own CA](docs/online.md#i-already-have-a-ca) · [KyleMercer fork](docs/migration.md#migrate-from-kylemercers-fork)

[Development](docs/development.md) · [Changelog](CHANGELOG.md) · MIT license
