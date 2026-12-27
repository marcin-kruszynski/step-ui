# Step UI

Issue TLS certificates for your homelab, track expiry and renew them in one web panel. Docker Compose starts Step UI and a separate **step-ca** certificate authority (CA) and connects them automatically.

<a id="quick-start"></a>

## Quick start with Step CA

**Isolated preview only.** Version 4.0.0 was withdrawn. This branch has no public UI image, so build it locally. Use a disposable Linux AMD64 or ARM64 host with Git, Bash, Docker Engine 29 (containerd image store), Buildx, Compose 5.8.1 and network access.

Start at the root of this branch’s Git checkout in a clean shell. The build tags the image for [this Compose file](compose.trial.yml). No private registry is needed. Use an unused project name (`step-ui-preview` below).

```bash
STEP_UI_IMAGE=localhost/step-ui:0.0.0-trial.1 scripts/build.sh &&
mkdir -m 700 "$HOME/step-ui-preview" &&
cp compose.trial.yml "$HOME/step-ui-preview/compose.yml" &&
cd "$HOME/step-ui-preview" &&
docker compose up -d &&
docker compose ps -a
```

Stay in the new directory. Compose selects a different file in the checkout. Wait for `init-ca` to exit with code 0 and both `step-ca` and `step-ui` to show **healthy**. Create your administrator in a private interactive terminal.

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
