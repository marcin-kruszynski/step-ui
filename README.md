# Step UI

Issue and renew TLS certificates from a web panel. Step UI tracks the inventory and a separate Step CA signs certificates.

**[Upgrading from 3.x?](docs/migration.md)** Keep your existing CA and accounts. Use the migration guide before running any commands below.

## Quick start

Version 4.0.1 · [Latest stable release](https://github.com/marcin-kruszynski/step-ui/releases/latest) · [Download compose.yml for v4.0.1](https://raw.githubusercontent.com/marcin-kruszynski/step-ui/v4.0.1/compose.yml)

For a **new installation**, use Linux AMD64 or ARM64, Docker Engine 29 with the containerd image store, Compose 5.8.1, curl and free local ports 3000 and 9000. Use a clean shell without inherited Compose or CA settings.

```sh
project=$(mktemp -d ./step-ui-XXXXXXXXXX) &&
cd "$project" &&
curl -fsSL https://raw.githubusercontent.com/marcin-kruszynski/step-ui/v4.0.1/compose.yml -o compose.yml &&
docker compose up -d &&
docker compose ps -a
```

Keep this directory. Wait for `init-ca` to exit with code 0 and both `step-ca` and `step-ui` to be healthy. Check again with `docker compose ps -a`. Create an administrator in a private terminal.

```sh
docker compose exec step-ui ./main admin create
```

Enter a username and a unique password of at least 12 characters. Sign in at **http://localhost:3000** on the Docker host. [Connecting from another computer?](docs/online.md#remote-browser)

## Your first certificate

Open **Issue Certificate**. Enter `nas.home.arpa` in **Common Name (CN)**. Choose **CA default** and **PEM bundle**, then **Issue Certificate** and **Download Certificate Bundle**. Save the ZIP privately before leaving the page. **It contains the private key.**

[Install the certificate](docs/panel.md) · [Trust the CA](docs/online.md#device-trust) · [Renew](docs/certificates.md) · [Manage accounts](docs/administration.md)

[Back up](docs/operations.md#storage-and-backups) · [Update](docs/online.md#updates) · [Use your own CA](docs/online.md#i-already-have-a-ca) · [Development](docs/development.md) · [Changelog](CHANGELOG.md)
