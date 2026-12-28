# Local checks and the 3.x reference

Use a trusted checkout on a disposable Linux amd64 Docker host with Bash, Git,
GNU tar/coreutils, Python 3.10+, Docker Engine with the containerd image store,
Buildx and access to the local Unix socket. Allow room for the Go race build,
Chromium and both releases. Compose v5 comes from the Docker CLI image.
No local Node, Go, Step CLI, browser, .env, login, registry or running CA is
required. Do not run unreviewed host scripts on a shared machine. Docker
access gives the host orchestrator control of the daemon.

From the repository root, use `bash tests/ci/run all` or run one job at a time.

```sh
bash tests/ci/run guard
bash tests/ci/run controls
bash tests/ci/run server
bash tests/ci/run panel
bash tests/ci/run config
bash tests/ci/run installers
bash tests/ci/run lint
bash tests/ci/run bootstrap
bash tests/ci/run browser
bash tests/ci/run transition
bash tests/ci/run baseline
```

For an intentional failure run `bash tests/ci/run negative` separately. Expect
exit 1 and “root mismatch”. The guard also tests a duplicate project, foreign
storage, unsafe mounts and endpoints, SIGTERM and survival of a second
sentinel project. Never substitute a live issuer or a real login.

The runner archives a working tree snapshot and checks its tree ID.
Use a clean checkout for release evidence. The
release jobs require local tags and check their peeled commits. To check
the sources independently run the following in a full clone.

```sh
for tag in v3.0.0 v3.1.0 v3.1.1 v3.2.0 v3.3.0; do
  git rev-parse "refs/tags/$tag^{commit}"
done
git ls-remote https://github.com/actions/checkout.git refs/tags/v6.0.2
```

| Tag | Expected commit | Coverage |
| --- | --- | --- |
| v3.0.0 | c8f1c782bb1b286e213371c0fd9711a147b09147 | Seed, migrate directly and restart 4.0 |
| v3.1.0 | be0bea1c906d07518ec7b8cab5a9c8a4baa50073 | Seed, migrate directly and restart 4.0 |
| v3.1.1 | c83ee9e50af8cadcc6b5e62833c532f564ad6316 | Seed, migrate directly and restart 4.0 |
| v3.2.0 | c7c56659c58496aef20f8ca9222526b35bba8c9d | Restart, upgrade a restored copy and roll back |
| v3.3.0 | cde7536392ee6d52b308910b38300bffa7d751df | Clean start, restart, fresh restore and baseline |

The migration job builds each release separately. It checks the original project and release record, runs doctor and migrate on isolated copies, then restarts the server. For 3.2 and 3.3 it also tests OIDC, a return to the original images with the same issuer, and preservation of access and issuance records. The 3.3 job includes TLS rotation, lost responses and refusal cases. To run with only local release objects, use `bash tests/ci/run migration TREE "" PRIVATE_TEMP_DIR local-sha` with the exact current tree and a private absolute temporary directory.

## Jobs and isolation

Only a manual run on `master` executes this workflow, and it runs the whole
chain before a release: the independent checks and all three historical jobs on
ephemeral hosted runners, then the distribution jobs. No pull request and no
push starts it. Checkout v6.0.2 resolves to
`de0fac2e4500dabe0009e67214ff5f5447ce83dd`. The workflow grants read-only
contents access and disables checkout credential persistence. Historical and distribution jobs use a disposable Docker engine with the
containerd image store for compressed layer measurements and Docker TAR export.
Only that manual run on master transfers artifacts. The AMD64 and ARM64 jobs
upload separate inputs. Stage checks both
against the job digests, then passes the candidate and the public verification
key to the two native jobs. Each transfer stays within one run and attempt,
with one day of retention for intermediate TARs. TAR preserves hidden files and modes. The separate release artifact lasts seven days. It carries the original OCI bytes, provenance, scans and private compatibility fixtures. Both native jobs check the same material digest and pull through a loopback registry. Each builds the synthetic seed from the pinned 3.3.0 backend in a full checkout. The native migration test uses the verified release TAR, checks both platform records and the running manifest, and exercises both CA types over HTTP and HTTPS. It uses API login. Local assembly also checks the rendered footer and the private update pair with Chromium. Only their joint success permits the final upload. The receipt job binds the service artifact ID, ZIP digest and TAR digest to this attempt. [Operator instructions](release.md). Private lab signing keys stay on the signing runner.
There is no shared Actions cache, repository write, release or image publication.

* Server runs Go 1.27 with CGO and SQLite, `go test -race -count=1 ./...`
  and `go vet ./...`. JSON events must include the protected PFX case,
  the key bundle case and all seven key subtests from the pinned Step CLI.
  Panel installs the lockfile with Node 24 and npm ci
  with lifecycle scripts disabled, runs every Node test, ESLint, TypeScript
  without emission or incremental files and the Next production build.
* Config renders the Compose combinations. Installers run the launcher and
  wizard suites. These containers have no daemon socket. Lint runs
  actionlint v1.7.10. Go, Node and Python output is reduced to test
  counts. Empty suites and skipped cases fail. Disposable negative runs
  remove Step CLI, Bash and the wizard suite and check their exit codes. A failed stage returns nonzero. Output from tests that
  may contain credentials is discarded. Use the job and stage to isolate a
  failure. Do not enable tracing or upload container logs.
* Bootstrap executes the assertions in tests/test_bundled_bootstrap.sh twice.
  A temporary script copy uses the prebuilt pinned custom CA and a minimal
  Compose model with networking disabled. The adapter omits the redundant
  build and broad removal flags. The only host bind is a read-only archived
  initializer. Both EC P-384 and ML-DSA-65 roots exercise ML-DSA issuance,
  verification, repeat initialization and refusal after loss of CA state.
* Browser uses the current application images, the bundled initializer and
  real Step CA. Playwright drives Chromium in two fresh contexts. The
  application, CA and browser share a network namespace with only loopback.
  No ports are published. Local login is the only provider. The disabled
  webhook uses an invalid domain. No test container receives a Docker socket.
  Dependency downloads happen during preparation. The runtime has no route
  to external services. The temporary application Dockerfiles retain the
  service ignore rules. Go modules and npm packages are fetched from the
  public proxy and registry, with npm lifecycle scripts disabled. Source
  scripts, dependency rebuilds and application compilation use BuildKit
  network none. Base OS packages and the pinned CA source are prepared
  separately. BuildKit may reuse immutable layers. Mutable cache mounts
  are removed from the adapters. No global pruning is performed.

Controls verify excluded build inputs, offline install and compile scripts,
generator failure, collisions and injected listing and removal failures.
TERM and INT are sent to separate runner processes during delayed Compose
initialization and a blocking copy between two disposable volumes.
Every run uses an independent owner label and records exact image tags
and IDs in private scratch storage. The outer sweep retries cleanup and
still fails the run on a cleanup error.

The runner clears the environment, creates a private scratch directory,
bounds execution and handles HUP, INT and TERM. It uses random project and
ownership labels, disposable volumes and run-specific image names. Do not
use global cleanup commands. SIGKILL or daemon loss can prevent cleanup.
Use a fresh disposable runner if interrupted that way.

## What survives

The fixture creates separate admin and Viewer accounts, an active certificate,
a revoked archived certificate, audit events and encrypted disabled webhook
settings. It compares the public PEM and DER root, leaf serial and hostname,
chain signatures, retained file digests, record and audit identities, login,
Viewer read access and forbidden writes. The alert view reports “set” only
after successful authenticated decryption. Browser steps include login,
Inventory, filling the issue form and reloading details. Version 3.2 requires
reopening the dialog after refresh. Version 3.3 uses the record URL, checks
owner and service, and verifies the Operations page and completed result
by case ID, certificate ID and serial. Every issuance needs verified leaf
evidence matching the actual CA, issuer and leaf. Every required audit event
is compared by action and identity. Viewer role denial is distinguished from
a missing session marker. Separate stopped copies lose one archived
issuance audit row or one proof. Each must fail its specific assertion. Status reads never resubmit issuance.
Private bundles are not recovery artifacts. The older version has no such
journal or metadata checks. Existing signing failure and recovery tests
remain in the server and panel jobs.

The harness stops UI, API and CA before copying. It separately copies and
compares authority, client connection and inventory volumes inside Docker.
A fresh set receives the restore. Upgrade adds two new records and checks
all four after restart. Rollback uses another copy of the untouched original
backup. It never opens upgraded data with an older binary. The two tags use
identical CA and initialization sources. No database, credentials, cookies,
key material or browser profiles are exported.

## Comparing measurements

Repeat baseline on the same host with identical image inputs and load.
Each baseline invocation runs two fresh installations sequentially with
the same prepared images. It reports OS, CPU, memory, tool versions,
image IDs and BuildKit material digests. The page cache remains untouched.
The monotonic clock starts before CA container creation. Cumulative
milestones are successful Step health, backend healthcheck and HTTP 2xx
at the UI root. They include Docker startup and polling. Ten seconds later
the harness samples all working sets together via docker stats before
browser traffic. Each component and the API plus UI sum must have a range
of at most 5% of the minimum over three consecutive readings. Report the
median of that window. Fail after ten readings without stabilization.
Historical 3.3.0 Caddy runs separately with its stock HTTP page, without TLS or
proxy traffic, using the same memory criterion.

The layer tool reads local image-save OCI manifests for linux/amd64, counts
each compressed digest once and excludes metadata and attestations. It
requires compressed blobs and fails on incompatible exports. These are
local compressed payload bytes, excluding transport overhead. No registry
upload or download of application images is needed. Floating base tags,
package mirrors, build timestamps, host load and filesystem cache can
change results. Record the platform and versions for each comparison.

The installation job checks the single-service Compose model, starts the main
image in a closed Compose project, verifies SQLite, Step CLI and shutdown,
and requires startup to fail with a missing export before opening the database.
Run with `bash tests/ci/run installation "$(bash tests/ci/tree)"`.
The browser job also builds the root Dockerfile. Baseline and transition
continue to build the service Dockerfiles from their original release tags.
