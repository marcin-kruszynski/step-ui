# Issue your first certificate

1. Open **Issue Certificate**. Enter the service hostname under **Common Name (CN)**, for example `nas.home.arpa`. Add any other names clients use under **Subject Alternative Names**.
2. Keep **CA default** for the lifetime and **PEM bundle** for the format. Select **Issue Certificate**, then **Download Certificate Bundle**.
3. Save the ZIP before leaving the page. For a PEM-based server, install `fullchain.pem` and `privkey.pem`. You can optionally retain the public certificate and chain in **Inventory**. The private key is available in the issuance bundle only.

![Certificate request for photos.home.arpa and two alternate names, using ECDSA P-384 and a 90-day PEM bundle.](screenshots/issue-certificate-dark.png)

**Certificate keys.** ECDSA P-384 is the recommended default. Choose ML-DSA-44, ML-DSA-65 or ML-DSA-87 for post-quantum signatures when your CA, service and clients support them. RSA-3072, RSA-2048 and ECDSA P-256 are also available.

## What you can do

| Task | Where to go |
| --- | --- |
| Get a certificate onto another machine | **Issue Certificate** exports PEM or password-protected PFX. Over HTTPS, copy a one-time download command for Linux, macOS or PowerShell. It expires after five minutes. |
| Keep the private key on an appliance or server | **Sign CSR** accepts a certificate signing request by paste or file upload. Download the signed certificate and chain for the device. |
| Find and rotate certificates | **Dashboard** shows upcoming expirations. In **Inventory**, search by hostname, renew a keypair or revoke a serial. Move expired or revoked records to **Archive** and restore them later. |
| [Get certificate notifications](administration.md#certificate-events-and-ntfy) | **Alerts** checks the local inventory hourly when enabled. Set thresholds for delivery via email, webhook (including ntfy and Discord), Pushover or MQTT. Opt in to issuance, CSR signing, renewal and revocation per destination. |
| Give the team access | In **Settings**, create administrators or read-only viewers, or map identity-provider groups to those roles with OpenID Connect. |
| Trust the CA on a device | Open **Root CA** for the public certificate, **SHA-256 fingerprint** and device instructions. [Verify the fingerprint](online.md#device-trust) against the trusted host or CA administrator’s value before installing. |
| Set defaults | **Settings** includes DNS suffix and public PEM retention defaults and displays the root fingerprint. |

In **Inventory**, filter by **Active** and click **Expires** to bring the next certificate due for renewal to the top.

![Active certificate inventory sorted by expiry, with gateway.home.arpa due in two days and grafana.home.arpa in seventeen.](screenshots/inventory-dark.png)

[Downloads and renewal](certificates.md) · [Recover a signing operation](signing-operations.md) · [Accounts and alerts](administration.md)
