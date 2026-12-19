# Administration

## Accounts and single sign-on

Administrators can add users, change roles, reset passwords and delete accounts
from Settings. Viewers can inspect inventory, archived certificates, retained
public PEM and alert status. Certificate and configuration changes require an administrator. The last local
administrator is protected so recovery remains available when the identity
provider is offline. For automated first installation, set
`INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD` (at least 12 characters)
before startup. The values are used only while the account table is empty.

Local administrators and viewers can use **Settings → Change my password** and confirm their current password. This keeps the current session open and signs out their other sessions. When an administrator resets someone’s password, all sessions for that account end. SSO users change their password at their identity provider.

To enable OIDC, open **Settings → Single sign-on**. Register the displayed callback
at the identity provider, enter its issuer URL, client ID and secret, then map
your administrator and viewer groups. Test discovery and enable sign-in. Existing
Authentik installations can keep their group and username claims, scopes and
custom CA trust. The password login stays available. Provider identities use
the issuer and subject together.

## Audit Log

Administrators can open **Administration → Audit Log** to review events, newest
first in UTC. Search by actor or certificate ID, then filter by action and
result. **Recorded** means the event has no reliable success or failure status,
as with older unrecognized events and expiry alerts.

The log includes failed issuance, CSR signing, renewal and revocation attempts
after authorization. CA errors distinguish issuance, CSR signing and revocation.
Older entries may show a generic CA failure. A failed renewal normally refers
to the original certificate.

If the CA issued a certificate but key delivery failed, the log records a
single **Key delivery** failure against the new certificate. The reason can
identify a key, PFX or ZIP preparation problem. Revoke the new serial in
Inventory before retrying. No issuance or renewal alert is sent in this case.

The log displays fixed reasons and omits free-form historical details. Protect
database backups because older rows can still contain sensitive information.

The admin-only `GET /api/audit` returns `events` and `has_more`. Use `limit`
(1–100, default 25) and a nonnegative `offset` to page through matching rows.
For example, `/api/audit?action=renew&result=failure&q=alice` finds failed
renewals matching `alice` in the actor or certificate ID.

## Expiry alerts

Viewers can see whether alerts are on, the check interval and the last check time.
Only administrators can view settings, recipients, alert history and delivery diagnostics.

As an administrator, open **Alerts** to enable hourly checks on the local, unarchived inventory.
The default thresholds are 30, 7 and 1 day before expiry, plus expiry itself.
Choose a time zone and add SMTP, a generic/ntfy/Discord webhook, Pushover or
an MQTT broker. Administrators can test a destination or run a check immediately.
Successful channels and historical deliveries are remembered across restarts.
A failed channel can retry without resending to channels that already accepted
the alert. SMTP and MQTT support private CA trust when configured. Back up
`settings.key` together with the database to preserve encrypted credentials.

### Certificate events and ntfy

In **Alerts**, turn alerts on and add or edit a destination. Under **Additional
certificate events**, select issuance, CSR signing, renewal or revocation.
All four start off for every destination, including existing ones. A renewal
sends only the renewal event. Expiry checks still apply to every enabled
destination.

For ntfy, choose **Webhook**, set **Format** to **ntfy**, and enter the full
HTTPS topic URL such as `https://ntfy.example.com/step-ui-certs`. Use the
final URL because destinations with events enabled reject redirects. For a protected topic, enter
`Bearer <token>` in **Authorization header**. Save and click **Test**.
Alerts encrypts both fields. No additional Compose or `NTFY_*` settings are
needed. Use a private topic with access controls.

Events include the action, timestamp, serial, expiry and common name when
available. They omit SANs, CSR contents, keys and audit details. **Hide
certificate names and step-ui links** removes the common name and link for
that destination and uses serials in expiry messages and retained MQTT topics.
For older records without a serial, Step UI uses the inventory ID instead.
Previously retained MQTT messages remain on the broker until cleared.
Inventory and local expiry history keep their names.

Generic JSON webhooks identify the action in `event` (`issued`, `signed_csr`,
`renewed` or `revoked`) and include metadata under `certificate`. MQTT sends
the event on `<prefix>/alerts` without retention. The expiry payload is unchanged.

Step UI queues events after committing the inventory and audit changes.
Operations performed directly on the CA are outside this scope. Delivery
runs in the background and failures appear on the destination. Events have
no retries or delivery history. Restarting, saving alert settings or filling
the 64-event queue can drop pending notifications. Use the audit log for
the permanent record.

If settings change during an expiry check, pending sends to changed destinations
wait for the next eligible check. A notification already in transit cannot be recalled.

## API access

Sign in with a local account or SSO. Protected API routes require a session
cookie, and administrative actions require the administrator role. Writes
must come from the configured browser origin. Public `/config` returns only
the browser-facing API URL.

If you used `API_AUTH_TOKEN`, [restrict direct API access before upgrading](migration.md#api-auth-token).
