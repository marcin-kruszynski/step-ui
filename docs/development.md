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
`python3 tests/test_wizard.py` for guided configuration and dotenv handling.

Before running `bash tests/test_bundled_bootstrap.sh` for initialization and
recovery in disposable Docker volumes, [build the local UI image](online.md#prepare-the-local-image)
on the same engine. The test defaults to `localhost/step-ui:$(cat VERSION)`.
If you built with a custom tag, export the same `STEP_UI_IMAGE` for the test.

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

[Build and verify the local image](online.md#prepare-the-local-image) with Buildx.
`scripts/build.sh` snapshots the working tree via `tests/ci/tree`, builds the archived
Dockerfile directly and loads the image into the local engine. It records VERSION,
the source tree, UTC date and Git revision (`uncommitted` for a changed tree).
For an isolated test, set `STEP_UI_IMAGE` to a unique unused local tag and put
that same tag in `x-ui` in the disposable copy. Compare the image labels and
`/api/version` before testing.

See [Local checks and the 3.x reference](ci.md) for all CI jobs, offline browser tests and release rehearsals.

## Configuration and script map

| Path | Consumers and dependencies |
| --- | --- |
| [Standalone Compose](online.md) | Only `compose.yml` starts the default pair. `samples/` has one external CA example. `migration/3.3.0/` keeps each issuer and transport combination standalone so an upgrade needs one explicit file and no overlays. |
| Runtime | The Dockerfile copies `issuer-start.sh`, `init-step-ca.sh` and `prepare-state.sh` from `scripts/` into the UI image. |
| [Archived launchers](deployment.md#archived-launcher-reference) | `scripts/distribution/legacy/` holds kit inputs only. The installer places the launchers, environment template, original base, CA, HTTPS and provisioner overlays beside the delivered scripts directory. Run them only in a complete project. |
| [Distribution rehearsal](distribution.md) | `installer.py` maps source paths to the original kit layout and authenticates delivered files. The wizard, preflight and switch tools still resolve paths inside that project. Keep the CI context and transfer checks in sync. |
