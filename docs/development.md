# Local development

The Next.js frontend calls a Go API built with Gin. The backend uses the Smallstep CLI to communicate with Step CA and SQLite to store certificate records and audit events.

## Backend

Install Go 1.27 or newer, a C compiler and the Smallstep CLI. Configure an [existing Step CA](deployment.md#connect-an-existing-step-ca). The development server and
admin CLI load CA and database settings from the environment or the project's
`.env` file. Relative database paths are resolved from the working directory.

```bash
cd backend
go run ./cmd admin create  # first run only
go run ./cmd
```

## Frontend

From the repository root in another terminal, use Node.js 24 and npm.

```bash
cd frontend
npm ci
npm run dev
```

## Tests

Run `python3 tests/test_compose.py` to check the HTTP and HTTPS configurations,
port bindings and proxy network with Docker Compose. `python3 tests/test_launcher.py`
checks the setup actions and mode flags. Run
`python3 tests/test_wizard.py` for guided configuration and dotenv handling, and
`bash tests/test_bundled_bootstrap.sh` for the one-time initialization and
recovery tests in disposable Docker volumes.

### SSO session tests

From the repository root, run the focused tests with Go 1.27 and Node.js 24.
The backend tests use temporary SQLite databases, a loopback OIDC test provider
and a test clock. They need no Step CA or external provider.

```sh
(cd backend && go test -race -count=1 -run 'Test(OIDC|RevokeSSO|UpgradeExpiresOnlyLegacySSO)' ./internal/api ./internal/auth)
(cd frontend && npm ci && node --test tests/sso-sessions.test.mjs)
```

For a separate provider integration check, use a disposable realm and test
accounts. Check the [group change outcomes](administration.md#sso-sessions-and-group-changes)
with two independent sign-ins. Verify group membership at the provider and
use only the identity endpoint to check each session. Test both a missing
claim and an explicit empty array. Keycloak's group membership mapper can
omit the claim when the last group is removed. Enable refresh rotation with
zero reuse. Check continuity for two intervals, an idle first request,
concurrent reads, a provider outage and recovery, account removal and
disablement. Confirm the local administrator remains signed in.

## Image builds and version information

Run `bash scripts/build.sh` in a Git checkout to build the single step-ui
image with Compose. The script records the complete working tree ID using
a temporary index, plus a UTC build date. The version comes from VERSION. The script forwards build options and writes to the
terminal. For a source archive without Git, supply APP_VERSION from VERSION, GIT_SHA and BUILD_DATE
and run `docker compose -f docker-compose.yml -f docker-compose.build.yml build step-ui`.
The image provides its own health check. Compare /api/version with the
image revision before switching users over.

See [Local checks and the 3.x reference](ci.md) for all CI jobs, offline browser tests and release rehearsals.

## Configuration and script map

| Path | Consumers and dependencies |
| --- | --- |
| [Standalone Compose](online.md) | The default `compose.yml` and five `compose.*.yml` files are independent. Two start new panels and four preserve the CA and transport choices of existing installations. The installer, transfer tests and `scripts/distribution/compose_trial.py` depend on these examples. |
| Source build | `scripts/build.sh` snapshots the checkout via `tests/ci/tree` and combines `docker-compose.yml` with `docker-compose.build.yml`. Set `STEP_UI_IMAGE` for the preview as shown in [image preparation](online.md#prepare-the-local-image). The default `step-ui:local` does not match the examples. |
| Runtime | The Dockerfile copies `issuer-start.sh`, `init-step-ca.sh` and `prepare-state.sh` from `scripts/` into the UI image. Standalone initialization depends on these files even without a launcher. |
| [Archived launchers](deployment.md#archived-launcher-reference) | `setup.sh` and `setup.bat` use `scripts/configure.py`, `scripts/preflight.py`, `example.env` and the base file. The CA and HTTPS overlays use `init-step-ca.sh` and `init-tls.sh`. The provisioner example mounts a secret. The kit and launcher tests still exercise these paths. |
| [Distribution rehearsal](distribution.md) | `scripts/distribution/` builds and verifies kits. The issuer lock pins the CA. `switch-ui.py` and `check-return.py` support switching and recovery checks. Keep the authenticated file lists and CI build context in sync. |

`scripts/image-info.sh` is a removal candidate. The Dockerfile writes build metadata directly and no in-tree caller was found. Check external builders before retiring it. Retiring the launcher overlays would first require replacing their kit, migration and CI consumers. Keep the base file for builds.
