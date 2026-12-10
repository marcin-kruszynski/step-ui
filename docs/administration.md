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

## Expiry alerts

Open **Alerts** to enable hourly checks on the local, unarchived inventory.
The default thresholds are 30, 7 and 1 day before expiry, plus expiry itself.
Choose a time zone and add SMTP, a generic/ntfy/Discord webhook, Pushover or
an MQTT broker. Administrators can test a destination or run a check immediately.
Successful channels and historical deliveries are remembered across restarts.
A failed channel can retry without resending to channels that already accepted
the alert. SMTP and MQTT support private CA trust when configured. Back up
`settings.key` together with the database to preserve encrypted credentials.

## API access

An existing optional `API_AUTH_TOKEN` adds a bearer check to the API while
keeping session and browser-origin checks. Configure the token on the backend
and frontend server. The browser receives a short-lived signed value from
`/config`. Deploy both images together when this option is enabled.
