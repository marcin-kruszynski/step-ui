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

## Image builds and version information

Both images provide a Docker health check. `./scripts/build.sh` builds using `VERSION`,
the Git revision and the UTC build date as OCI labels and saves the build log
under `logs/`. Its default build project is `step-ui-build`, preserving its original image names. Set `COMPOSE_PROJECT_NAME` to build for a different project. It accepts Compose build arguments and individual service names.
Settings shows the two running image identities and their Go, Node and Next.js
versions. A normal Compose build reads the repository VERSION and base Git
revision and records a UTC build time in each image. Release builds can supply
APP_VERSION, GIT_SHA and BUILD_DATE. Source archives without a Git revision
are identified as such.
