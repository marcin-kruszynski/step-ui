# Step UI

Issue TLS certificates for your homelab, track expiry and renew them in one web panel. Docker Compose starts Step UI and a separate **step-ca** certificate authority (CA) and connects them automatically.

<a id="quick-start"></a>

## Quick start with Step CA

**Version 4.0.1-dev is local only.** Use disposable data and a test CA. [Prepare the local image](docs/online.md#prepare-the-local-image) on your Docker host. Copy [compose.yml](compose.yml) into a new private directory with a unique project name. Open a terminal there and run

```sh
docker compose up -d
```

Check `docker compose ps -a`. Wait for `init-ca` to exit with code 0 and both `step-ca` and `step-ui` to show **healthy**. Create your administrator in a private interactive terminal.

```bash
docker compose exec step-ui ./main admin create
```

Enter a username and a unique password of at least 12 characters at the prompts. On the Docker host, sign in at **http://localhost:3000**. From another computer, [forward the port over SSH](docs/online.md#remote-browser) first. Both services listen on loopback.

**Routine updates** require the matching image first. [Back up the stopped project](docs/operations.md#storage-and-backups), change only the version in `x-ui` and run `docker compose up -d` again. Keep the directory, project name, hidden files and volumes. Never use `down -v`.

[Existing 3.3.0 installation](docs/online.md#existing-installations) · [New panel with your own CA](docs/online.md#i-already-have-a-ca)

![Step UI dashboard in dark mode with eight example homelab certificates, two expiring soon and one already expired.](docs/screenshots/dashboard-dark.png)

## Guides

- [Issue your first certificate](docs/panel.md) · [Renew and download](docs/certificates.md) · [Accounts and alerts](docs/administration.md)
- [Compose and migration](docs/online.md) · [Backups and recovery](docs/operations.md) · [KyleMercer fork](docs/migration.md#migrate-from-kylemercers-fork)
- [Development and configuration](docs/development.md) · [Changelog](CHANGELOG.md)

Contributions are welcome via issues and pull requests. Licensed under MIT.
