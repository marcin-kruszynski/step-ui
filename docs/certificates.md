# Certificate downloads and renewal

## Choose how to deliver the key

Use **Issue Certificate** when Step UI should generate the keypair. Enter the names that clients use and select a lifetime allowed by the CA. **CA default** asks the CA to apply its normal lifetime.

New requests start with **ECDSA P-384** and the CA lifetime. Administrators can set the initial key type and validity in whole days under **Settings → Certificate Issuance Defaults**. The validity also applies to the **Sign CSR** form. Leave it blank to use the CA lifetime. Both forms allow per-request overrides. Choose **RSA-3072** for systems that require RSA. ECDSA P-256 and RSA-2048 remain available for older clients. The renewal form starts with the recorded key type.

For post-quantum service authentication, select **ML-DSA-44, ML-DSA-65 or ML-DSA-87**. The bundled issuer supports all three. With an external CA, confirm that it accepts ML-DSA CSRs. The service and its clients must support the selected signature algorithm and certificate chain. A classical CA signing an ML-DSA leaf still uses a classical signature. TLS negotiates its key exchange independently of this choice.

| Target | What to use |
| --- | --- |
| Web server that accepts PEM | Download the ZIP. Install `fullchain.pem` with `privkey.pem`. The ZIP also contains the individual leaf, intermediate chain and installation instructions. |
| Appliance that imports PKCS#12 | Select **PFX/PKCS#12 Bundle**, set a password, and import `cert.p12` from the ZIP using that password. The private key is inside the PFX. |
| Device that already has its own key | Open **Sign CSR**. Paste or upload its PEM certificate signing request, select the lifetime, and download the signed certificate and chain. The device keeps its key. |

**Save the issuance bundle before closing or refreshing the page.** While the result is open, you can download the browser copy again. Select public certificate retention when issuing or signing to make the leaf and intermediate-chain PEM available later in Inventory. Administrators can set the retention default in **Settings → Certificate Issuance Defaults**.

For PFX, use a single-line password without trailing whitespace. The exporter cannot encode characters above U+FFFF, including most emoji. Step UI checks the password before contacting the CA.

## If key delivery fails

**Key delivery failed** means the CA issued a certificate but Step UI could not prepare its private key bundle. The certificate can still be active. Search **Inventory** for the serial shown in the error and revoke that serial before trying again. For a renewal, the error identifies the new certificate. The original remains unchanged. Retained public PEM files cannot recover the private key.

The issue and renew APIs return HTTP 500 with `code` set to `delivery_failed` and the new `certificate`, including its ID and serial. The certificate's `key_delivery` field records `failed` or `prepared` independently of revocation and expiry. It is absent for older records and CSR signing. `prepared` means the server built the bundle. Step UI cannot confirm that a client saved it. If the inventory transaction itself fails, the response contains `inventory_failed` and the serial for revocation directly at the CA.

## Download once from a terminal

1. Open Step UI over HTTPS with an HTTPS API endpoint. Select **Prepare a one-time terminal download** before issuing the certificate.
2. Under **Download from a terminal**, select Linux, macOS or Windows (PowerShell). Copy the command and run it on the destination machine. It needs curl 7.83 or later, network access to the endpoint and trust in its TLS certificate.
3. Protect the command and its shell history entry like a password. The first authorized request consumes the download, even if the transfer is interrupted. The backend holds the encrypted ZIP in memory for up to five minutes from issuance. Restarting the backend invalidates the command. If the transfer fails, save the browser copy while the result is still open.

## Renew, revoke or archive

In **Inventory**, find the hostname and open its details to check the serial and expiry. Choose **Renew** to review the existing hostname, SANs and key type. The lifetime starts at the last requested number of days, or 0 (CA default) for older records without a saved duration. Edit it, choose the key and download format, then submit. The replacement gets its own inventory row. Download its new private key from the result. For a device-managed key, submit a fresh CSR. Install and test the replacement before revoking the old serial.

Step CA confirms revocation. With its default passive revocation policy, revoking a serial blocks future renewal. Immediate rejection by clients requires a revocation list and clients configured to consult it.

Archive expired or revoked records to remove them from the active inventory and expiry checks. Restore a record from **Archive** to return it to Inventory. Archiving and restoring affect the inventory listing only.
