# Static panel trial

This is a local test target. Do not switch an existing installation. Use
`bash tests/ci/tree` at the repository root and record its full output.
Run `bash tests/ci/run browser <tree> <absolute-new-output-directory>`.
Use `compare` for v3.3.0 and `dev` for the development proxy. The browser
job starts disposable Go, CA and Chromium containers sharing loopback,
with no host ports. Only the application container serves HTTP for the UI
and API. Its Dockerfile is the main Dockerfile, used directly by tests/ci/build
to isolate dependency retrieval. The earlier build uses the same source
tree with suffix -A. The final build identifies itself by the tree alone.
Do not edit sources during checks. Without an explicit tree the runner
requires the complete checkout to match the committed tree.

Go owns /api/* including /api/auth/oidc/callback, /health, /readyz,
/config, /login, /roots.pem and /root.cer. It serves the remaining page
routes and App Router data from a verified read-only snapshot of /app/web.
Readiness requires a loaded export and reachable database. Health is
independent of the external CA. /system-info and /api/system-info are
retired. Use authenticated /api/version for system details. Go serves the same routes over HTTP or HTTPS.

For development Next dev serves pages on loopback port 3000 with rewrites
to Go on 127.0.0.1 port 8080. Set STEP_UI_ORIGIN to the exact browser
origin. API-only Go has no export and does not claim panel readiness.
When the public scheme, host or port changes, update STEP_UI_ORIGIN,
the callback in SSO settings and the provider's registered redirect URI
to the same origin plus /api/auth/oidc/callback. Keep local login available.

Save open downloads before refreshing. A status read cannot recover a
private key. Stop the writer before switching builds. For rollback start
3.3.0 against a separate pre-trial copy. Never share a writable database.
