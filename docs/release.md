# Release operator

**Production publication is blocked before the first write, including the Git tag.** The current GHCR protocol cannot supply the required independent actor evidence. The read-only plan and local export remain available. No flag, terminal answer or package setting can override the block. The publication sequence below documents the protocol exercised on loopback and the checks required before a future implementation can publish.

These are future operator steps, each subject to approval. Nothing in CI publishes to Git, GitHub Releases or a registry. Only use a trusted Linux workstation, the reviewed clean master checkout, a private directory on local storage and an exclusive publication window. Prevent concurrent writers. Registry tags lack an atomic compare-and-swap guarantee. Never use a diagnostic bundle, fixture, candidate, local signature, copied artifact name or a local description of a run as authorization.

## Rehearse locally

Run from the repository root with a dedicated lab Docker engine, both cached Alpine platforms from tests/ci/registry-smoke, binfmt for the second architecture and a private directory containing the pinned archives from scripts/distribution/tools.lock. These commands exercise the CLI over loopback and run tiny containers from a real registry. Replace /private/step-lab with the existing private lab path.

```bash
umask 077
lab=/private/step-lab
mkdir -p "$lab/home" "$lab/tmp"
env -i HOME="$lab/home" TMPDIR="$lab/tmp" PATH=/usr/local/bin:/usr/bin:/bin \
  python3 -B -m unittest discover -s tests -v
bash tests/ci/registry-smoke "$lab/tmp" "$lab/tools"
```

The HTTP double runs the same CLI with a pseudo-terminal, a private credential pipe, synthetic service responses and a fixed synthetic checkout. It never uses a real PAT. The local service keeps a ledger for the grant subject and the actual writer. The test adapter is confined to tests/test_release.py. A separate case uses the production adapter against the same loopback transport and requires a blocked plan with zero writes. The small test checks byte preservation, setup pull and execution on AMD64 and ARM64. It does not test the Step UI application.

After review, use the [full rehearsal](distribution.md) on the final clean commit. With the five historical commits present but no Git tags, use the following local-only variant. Keep enough disk space for both architectures, scan reports, registry, TARs and temporary exports.

```bash
set -euo pipefail
work=$(mktemp -d "$lab/tmp/full.XXXXXXXX")
cp -R "$lab/tools" "$work/tools"
run=$(openssl rand -hex 12)
bash scripts/distribution/run amd64 "$work" "$run"
amd=$(cat "$work/amd64.digest")
bash scripts/distribution/run arm64 "$work" "$run"
arm=$(cat "$work/arm64.digest")
bash scripts/distribution/run assemble "$work" "$run" "$amd" "$arm" local-sha
```

A scan rejection stops assembly. Never promote a diagnostic result. Assembly checks both verified transfers, the historical migrations, the disposable offline test suite and a fresh loopback registry on each platform. For the latter the same installer generator targets a random loopback repository with the original index digest. The test fetches through setup, runs the external wizard, restarts the stack and checks login and API version over HTTPS against an isolated test CA. A separate fresh project uses the delivered lab-ca archive with its own file checks and the official Smallstep index. It verifies both platform manifests, stops the HTTP stack, starts only the existing issuer, waits for health, runs doctor, restarts without building and checks the same inventory, CA, login and API version. The isolation override selects the architecture for all four services, including both initializers. A local QEMU result cannot replace the two native jobs.

## Verify the service run

After merge and separate authorization run **Step UI checks** manually on master. Require a complete successful attempt, including both native runners. Rerunning only failed jobs is insufficient. Work from exactly that master SHA and tree before the seven-day artifact expiry. The operator reads the current master, workflow path, event, latest run attempt, repository IDs, all required successful jobs and the receipt in the service job list. It checks the immutable artifact ID, ZIP digest and inner release.tar digest, validates the OCI graph, build and scan subjects, then regenerates every installer from the checkout for byte comparison. Every invocation downloads fresh material.

Use a personal classic PAT for marcin-kruszynski (3131341) with public_repo, read:packages for inspection. Do not request write:packages to clear the actor block. A future registry writer would also need that scope. No delete permission is needed. No CI token, app, bot, credential helper fallback or Docker login is accepted. Keep trace, shell recording and core dumps off. In a private Bash terminal the example uses an existing Secret Service entry selected by service and account. Use the actual store selector if different. Its one-line output goes **only** into a pipe on descriptor 3. No command argument, environment variable, file or command substitution holds the token. Standard input remains the terminal. The operator closes descriptor 3 after reading it. Local Git runs before the read with a clean environment and closed extra descriptors. The operator starts no subprocess after that point.

```bash
set +x
ulimit -c 0
umask 077
read -rp 'Successful Actions run ID > ' run
read -rp 'Attempt number > ' attempt
read -rp 'Absolute path to the approved English notes > ' notes
state="$HOME/step-ui-release-4.0.0"
mkdir -p -m 700 "$state"
step_release() {
  env -i HOME=/nonexistent PATH=/usr/local/bin:/usr/bin:/bin TMPDIR="$state" \
    python3 -IB scripts/distribution/release.py "$@" --run "$run" --attempt "$attempt" \
    --notes "$notes" --state "$state" --credential-fd 3 \
    3< <(secret-tool lookup service step-ui-release account marcin-kruszynski)
}
step_release plan export
read -rp 'Reviewed plan hash including sha256: > ' approval
step_release execute export --approve "$approval" --output "$state/verified"
```

Use a new absolute destination. Keep the state directory, pending records, ZIP, release.tar, source evidence, OCI layout, scans and job logs private. Only **verified/material/assets/** contains user files. These are four installer TARs (external and lab-ca for each architecture), two UI CycloneDX reports and SHA256SUMS. Check with `(cd "$state/verified/material/assets" && sha256sum --strict -c SHA256SUMS)`. No issuer image, previous image, test key, credential or production signature is delivered. The export is for inspection. It cannot replace service verification.

## Publication sequence pending registry actor evidence

Stop at any blocker. For **each** phase run a fresh read-only plan, compare the SHA, tree, run, attempt, index, actions, pending operation, mode, package and notes with the approval, then use its exact hash. The terminal authorizes only that hash. Execution reacquires the source and recomputes the plan under the exclusive lock before any write. Answer yes only on the terminal if that plan is authorized. The notes file is the approved text from STEP. The operator adds the image pin, package, checksum, asset, versioned documentation and comparison links. A changed plan requires a new review. The examples below show the commands separately to preserve each decision.

```bash
step_release plan images
read -rp 'Approved images plan hash > ' approval
step_release execute images --approve "$approval"
```

Git v4.0.0 is a lightweight ref to the checked commit. Before creating it, both the plan and the locked execution independently check the subject of a registry grant requested with pull and push scope. Each check uses only GET and discards the grant. Every registry write requires a fresh grant and its own evidence. The two fixed registry tags v4.0.0 and 4.0.0 must resolve to the very same index. Existing matching objects are reused. Conflict stops the operation.

A pre-existing package must already be public and linked to marcin-kruszynski/step-ui. Never change its settings. The first images plan for an absent package ends at the first platform manifest. Missing metadata, a private package or a missing link stops publication there. Follow [the recovery sequence](#actor-evidence-and-interruption) to record the first verified ID before any separate visibility decision. Only the owner can resolve the settings of a confirmed new package. The tool never changes them.

```bash
step_release plan draft
read -rp 'Approved draft plan hash > ' approval
step_release execute draft --approve "$approval"
```

Verify the English draft, download links and assets. The command checks unauthenticated package access with an anonymous pull grant, both tags, the digest, both manifests, configs and layers and the public documentation links. A draft's files are verified using authenticated downloads. Public asset URLs are checked after publication. Proceed only with explicit authorization for the stable release.

```bash
step_release plan publish
read -rp 'Approved publication plan hash > ' approval
step_release execute publish --approve "$approval"
```

After stable release acceptance and a separate decision to advance 4.0, 4 and latest, run the following. Existing channel targets must be provably older stable releases with matching immutable tags and source labels. Every matching channel must also return the same index anonymously, including all three channels on an empty plan. A failed anonymous read after a PUT leaves a pending operation. Restore access and reconcile by reads before proceeding. Matching channels receive no additional PUT. A newer release, unknown version, prerelease, damaged graph or same-version conflict stops promotion.

```bash
step_release plan channels
read -rp 'Approved channels plan hash > ' approval
step_release execute channels --approve "$approval"
```

## Actor evidence and interruption

Before and after every write the tool verifies GET /user with the same [personal classic PAT](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens), numeric account, user type, repository permission, scopes, master and run. It does not trust a separate logged-in client.

* Git ref creation and release publication require a new [repository event](https://docs.github.com/en/rest/using-the-rest-api/github-event-types) from the expected actor and repository. It must be absent from the pre-write snapshot and created in the five-minute request window by server time. CreateEvent must name the tag. ReleaseEvent must say published and identify that exact release and tag. An independent ref or public release read must match. Event delivery can be delayed. Overlapping pages, unambiguous records and intact snapshots are required. No terminal declaration replaces an event.
* Draft creation and asset uploads check author or uploader plus independent content readback. A release author's identity alone cannot establish who published the draft.
* [Registry authentication](https://docs.docker.com/reference/api/registry/auth/) exchanges the personal credential for an opaque bearer grant. GET /user authenticates the PAT. Neither that endpoint nor a repository scope identifies the subject of the grant used by the registry. A 201 or 202, request ID, package owner, PackageVersion, digest and independent content readback cannot identify the writer. There is no documented independent grant-subject lookup and operation receipt in this protocol. This blocks even the first upload POST. A missing reply also leaves the actual result uncertain.
* A production solution requires authoritative subject evidence before sending the exact grant and authoritative actor evidence tied to the same operation and response afterwards. The loopback ledger illustrates this requirement only. It binds a single-use grant to a receipt ID, observes the method, full destination, conditions and bytes actually sent, then records the actor and response. The client matches these independently, verifies the session or bytes by GET and rechecks the receipt on recovery. It never logs or persists the credential, grant or upload URL. The test ledger is unavailable on GHCR.
* The first manifest and every later manifest require GET /user/packages/container/step-ui with the expected owner, name, type, stable ID, visibility and any repository link. A delayed package read after a verified response and digest may be rechecked without rewriting the manifest.

Keep the original private state directory and approved notes. Never delete or edit the pending record, switch state directories, replace a version or use a different credential to force a retry. After interruption use the affected phase. For images the sequence is

```bash
step_release plan images
read -rp 'Reviewed resume plan hash > ' approval
step_release resume images --approve "$approval"
```

The plan hash covers the private journal, source and pending operation. Planning never modifies the journal. A lost registry reply or missing actor receipt stays blocked even if the bytes match. Wait for the event or package metadata if necessary.

1. If package metadata arrived late and the first package is private or unlinked, look for `record first package ID locally, keep pending`. Verify the displayed ID and approve that exact plan with `resume images` before any settings change. This performs only remote GETs, verifies the first manifest and its receipt again, and saves the ID and origin locally. The pending record must remain. If the ID is already recorded, keep it and wait for the owner.
2. Once the **same ID** is public and linked, run the sequence again. Only `reconcile by reads only` can clear a verified pending operation. It performs no remote writes. Stop on any ID change or discrepancy and preserve the evidence for the owner.
3. Review a fresh images plan and approve only the remaining operations before proceeding to draft.
