# Step UI 4.0.1 release operator

Only the interactive operator can publish. [CI](ci.md) has read-only repository permissions. Use a clean, reviewed master checkout, a private local journal, a trusted Linux workstation and an exclusive publication window. Registry labels have no guaranteed atomic compare-and-swap. Never use a diagnostic bundle or rebuild the accepted images.

To rehearse the plan, execution and refusals offline, run `python3 -B -m unittest discover -s tests -p test_release.py -v`. The fake service uses anonymous pipes and synthetic responses. The [private installation rehearsal](distribution.md) is separate.

## Verify the service run

After merge and separate authorization run **Step UI checks** manually on master. Require a complete successful attempt, including both native runners. Rerunning only failed jobs is insufficient. Work from exactly that master SHA and tree before the seven-day artifact expiry. The operator reads the current master, workflow path, event, latest run attempt, repository IDs, all required successful jobs and the receipt in the service job list. It checks the immutable artifact ID, ZIP digest and inner release.tar digest, validates the OCI graph, build and scan subjects, then regenerates every installer from the checkout for byte comparison. Every invocation downloads fresh material.

Use a personal classic PAT for marcin-kruszynski (3131341) with `public_repo` and `read:packages` for inspection. Images and channels also require `write:packages`, including the preflight before Git tag creation. No delete permission is needed. No CI token, app, bot, credential helper fallback or Docker login is accepted. Keep trace, shell recording and core dumps off. In a private Bash terminal the example uses an existing Secret Service entry selected by service and account. Use the actual store selector if different. Its one-line output goes **only** into a pipe on descriptor 3. No command argument, environment variable, file or command substitution holds the token. Standard input remains the terminal. The operator closes descriptor 3 after reading it. Local Git runs before the read with a clean environment and closed extra descriptors. The operator starts no subprocess after that point.

```bash
set +x
ulimit -c 0
umask 077
read -rp 'Successful Actions run ID > ' run
read -rp 'Attempt number > ' attempt
read -rp 'Absolute path to the approved English notes > ' notes
state="$HOME/step-ui-release-4.0.1"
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

Keep exports and test fixtures private. Use a new absolute export destination. Do not upload archives, installers, checksums or reports to the release.

## Publication sequence

For each phase, run `step_release plan PHASE` first. Check the source, run and attempt, both platforms, index, package ID, journal, notes and actions. Stop at any blocker. Execute only an approved hash with `step_release execute PHASE --approve "$approval"` after reading that phase's new hash into `approval`. Execution locks the journal and repeats verification before writing. Never carry a hash forward.

1. **images** requires the existing public package, its owner and repository link. Verify the personal account and registry grant before creating `v4.0.1`. Create the tag once with GraphQL `createRef`. Keep the verified receipt in the private journal before uploading images.
2. Transfer only the accepted Linux AMD64 and ARM64 images, shared index and fixed labels `v4.0.1` and `4.0.1`. A blob uses one POST with content and digest. Require 201 and a matching digest, then verify digest and size by HEAD. A 202 session is a stop. Compare full blob contents by digest after the platform manifest makes them readable. Check both images anonymously against the CI graph and verify the versioned links.
3. **draft** creates a release without attachments. Supply short approved English notes only. `release_text` appends the versioned migration, Compose and quick-start links. Verify the author and exact draft.
4. **publish** requires that same draft, a new published ReleaseEvent with the expected actor and an anonymous readback of the stable release.
5. **channels** checks the existing targets and their immutable anchors before moving `4.0`, `4` and `latest`. Verify all five labels anonymously. Check the public latest release, file download, clean start and master again after publication.

## Evidence and interruptions

For `v4.0.1` the actor evidence comes from **the mutation response itself**. Check the classic PAT through REST `/user`, repository ownership and push access before and after the request. Send the verified repository node ID, `refs/tags/v4.0.1`, approved commit OID and a fresh random `clientMutationId`. Require HTTP 200 without GraphQL errors and the same mutation ID. The returned ref must have prefix `refs/tags/`, name `v4.0.1` and a Commit target with that OID. Match the repository name and both repository and owner node IDs to REST. The returned owner must be User marcin-kruszynski, database ID 3131341, with `isViewer` exactly true. Independently read the exact REST ref and commit. Ownership, commit authorship or a later GET alone cannot establish the writer.

A matching response needs no CreateEvent. Check for conflicting events and retain the payload in the receipt. An invalid or incomplete response, account change or interrupted verification blocks resume even if an event appears later. Read-only recovery requires a recorded response loss after the HTTP client finished sending the mutation and successful account checks. A connection or send failure and any known non-200 status remain blocked even if the response body was lost. Require the exact REST ref and one new CreateEvent for the same tag, repository and actor within five minutes of the request, excluding pre-existing event IDs. Missing or ambiguous evidence keeps the operation pending. Never send another mutation or manually close the journal.

The GHCR decision applies only to `ghcr.io/marcin-kruszynski/step-ui` 4.0.1, the two platform graphs, their shared index and the five labels above. Check the same personal account (marcin-kruszynski, User 3131341), repository and write permission before and after **every** registry write. Require a fresh grant, registry response and independent content check. GHCR does not independently identify the actor of each request. This decision does not apply to Git, GitHub Releases or any other version.

On a mismatch or lost confirmation, stop and preserve the journal. Never repeat a write to discover its result. Plan the same phase again. A pending operation permits only read-only reconciliation with `step_release resume PHASE --approve "$approval"` using the new reviewed hash. Missing registry acceptance remains blocked even if the bytes appear. After reconciliation, review a new plan before continuing. Never discard a pending record, replace a fixed tag or change package visibility.
