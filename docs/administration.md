# Administration

## Accounts and single sign-on

Administrators can add users, change roles, reset passwords and delete accounts
from Settings. Viewers can inspect inventory, archived certificates, retained
public PEM and alert status. Certificate and configuration changes require an administrator. The last local
administrator is protected so recovery remains available when the identity
provider is offline.

For the first local administrator use `docker compose exec step-ui ./main admin create` in a private interactive terminal.

For unattended setup with standalone Compose, mount a private password file read-only on step-ui. Set `INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD_FILE` to the username and the file’s container path. Use a unique password of at least 12 characters and remove the inputs and mount after setup. The values are used only while the account table is empty.

Local administrators and viewers can use **Settings → Change my password** and confirm their current password. This keeps the current session open and signs out their other sessions. When an administrator resets someone’s password, all sessions for that account end. SSO users change their password at their identity provider.

To enable OIDC, open **Settings → Single sign-on**. Register the displayed callback
at the identity provider, enter its issuer URL, client ID and secret, then map
your administrator and viewer groups. Configure refresh and current group
claims as described below, then test discovery and sign-in. For existing
authentik installations, check the `offline_access` scope on both sides.
Local password login stays available. Step UI identifies each SSO user by
the combination of issuer and subject.

### SSO sessions and group changes

**Set up refresh before enabling SSO.** Allow the refresh token grant for the
confidential client. Map current groups to UserInfo as a list of names or one
nonempty name. Check a real sign-in after discovery. Without a refresh token
Step UI explains the configuration issue and starts no session.

In **Settings → Single sign-on**, set **Check active sessions every (seconds)**
to 30–300 (default 300). The backend silently refreshes active sessions.
Requests during the last third of an interval (up to 60 seconds) schedule one
check at the deadline. Checks do not schedule more checks. After inactivity
or a restart, the first protected request past the deadline must pass a check.
A page already open may still display old content until the next request.

Unchanged permissions keep the same session and original expiry (12 hours,
or 72 on migrated multi-user installations). Step UI stores the refresh grant
encrypted with the settings key and replaces it on rotation. Protect the
database and key separately. Changing the issuer, client ID, group mapping,
scopes or interval requires a new sign-in. Local password sessions are unaffected.

| Provider result | Step UI behavior |
|---|---|
| Admin becomes viewer | Continue the checked session as viewer and end the others. A promotion requires a new sign-in. |
| Empty list or only unrelated groups | End all sessions for that issuer and subject. Show **No access** until a new authorized sign-in. |
| Missing or malformed groups for a verified user | End all their sessions and keep the last known role. Check the mapping. |
| Refresh rejected with [invalid_grant](https://www.rfc-editor.org/rfc/rfc6749#section-5.2) | End that session only. Deletion, disablement, logout and expiration can look alike. Other sessions must pass their own checks. |
| Temporary outage or timeout | Block overdue operations with HTTP 503. Retry verification on demand after a 20-second backoff. No automatic replay of writes. A timeout alone does not sign you out. |

The window starts at the last check. Changes may take up to one interval
to affect access, plus any delay in the provider's data. The provider must
reject refresh for disabled or deleted users and return current groups.
[OIDC refresh](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse)
can omit an ID token. When advertised, [UserInfo](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse)
is authoritative. Step UI checks the subject and never fills in missing
UserInfo groups from a token. Without UserInfo each refresh needs a fresh,
verified ID token containing groups. A failed identity check cannot grant access.

- [Keycloak](https://www.keycloak.org/docs/latest/server_admin/#_offline-access) supports ordinary refresh and rotation. Avoid requesting `offline_access` by default. Offline tokens can survive provider logout.
- [authentik](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/) requires the `offline_access` scope and its mapping. [Authelia](https://www.authelia.com/integration/openid-connect/frequently-asked-questions/) requires an allowed refresh grant, scope and consent. Request [groups in UserInfo](https://www.authelia.com/integration/openid-connect/openid-connect-1.0-claims/).
- [Entra](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference) may replace JWT groups above 200 with a Graph reference. Step UI does not follow these references. Supply an explicit, limited group mapping.

This follows the [Grafana refresh model](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/).
Provider-initiated back-channel logout, as supported by [Nextcloud user_oidc](https://github.com/nextcloud/user_oidc#backchannel-logout),
is a separate feature and is not implemented here.

For immediate sign-out, go to **Settings → User Accounts** and choose **End
sessions** beside the SSO user. Confirm the username. This ends all their
Step UI sessions and invalidates sign-ins already in progress. The account
and provider session remain. For lasting removal, withdraw the groups at the
provider as well. If you choose your own account, you will be signed out.
**Administration → Audit Log → Sessions** records the administrator and
target user ID for this action.

### SSO availability alerts

In **Alerts**, turn on alerts and enable the destination you want to use.
Under **Service availability**, select **SSO verification outage and recovery**
and save. This choice starts off for every destination. Existing certificate
event choices are independent. Enabled destinations still receive expiry alerts.

An incident opens after at least two provider failures spanning **60 seconds**
without a successful verification. Connection failures, timeouts, HTTP 408
and server errors during discovery, token exchange or UserInfo count. A gap
over ten minutes starts a new sequence before an incident opens. A rejected
grant, an unrecognized identity or a change in groups cannot open an incident.
The first successful provider verification with valid group data closes it.
This threshold only controls notifications. Overdue access stays blocked
from the first failed check.

The backend observes actual SSO traffic, including scheduled checks for
recently active sessions. With no such traffic, detection or recovery can
be delayed indefinitely. A browser unable to reach the provider before
returning to Step UI may leave no server-side signal. No synthetic sign-ins
or periodic probes keep idle sessions alive.

The current incident and its audit entries survive a restart. Each transition
queues one event for opted-in destinations, containing only a fixed status and
timestamp. Generic JSON and MQTT use `sso_unavailable` and `sso_recovered`.
Delivery uses the existing in-memory event queue without retries. A restart,
a configuration change, a full queue or a delivery failure can lose a message.
Check the audit log for the recorded transitions.

### Local administrator access during an outage

1. Use a fresh browser profile, or choose **Sign out** on the paused
   verification screen. Open the usual Step UI address.
2. Enter the **existing local administrator** username and password in the
   password form. Leave the SSO button alone. No special account or role is
   required.
3. Check **Administration → Audit Log** for the local sign-in and filter
   by **Sessions**. Review affected users and use **End sessions** if needed.
4. After the provider returns, confirm a successful SSO sign-in or refresh
   and check the recovery event. Sign out of the local account.

Keep the local administrator credentials available independently of SSO.
Test this route before relying on it during an incident.

## Audit Log

Administrators can open **Administration → Audit Log** to review events, newest
first in UTC. Search by actor, target username or certificate ID, then filter by action and
result. **Recorded** means the event has no reliable success or failure status,
as with older unrecognized events and expiry alerts.

Session events identify the operator or `system`, the affected account and
the number of unexpired sessions ended. A checked session that continues as
viewer is reported separately. An invalid refresh grant means only that the
provider rejected that session. Historical events may lack these fields.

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
