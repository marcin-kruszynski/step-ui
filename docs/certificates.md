# Certificate downloads and renewal

**Inventory** shows unarchived certificates recorded by this Step UI instance. Certificates issued elsewhere, including via ACME, may be missing. An empty list or a search with no matches does not mean Step CA has no such certificate. Clear the filters, check **Archive** or verify the serial with the CA. If loading fails, select **Try again**.

Viewers can search and inspect records. Only administrators can issue, reissue, revoke, archive or restore certificates.

## Find a certificate and its owner

In **Inventory**, type part of a common name or alternative name, ignoring case. For a serial, enter the complete decimal value or prefix hexadecimal digits with `0x`. For example, `16` and `0x10` find the same known serial. Use **Details → Copy** and paste the entire serial into search. Keep the `0x` prefix shown for confirmed hexadecimal serials, even when they contain only digits. If an older record has no reliable encoding, search for the exact text shown in its details. A full serial match anywhere in Inventory takes priority over partial matches, even if your filters hide that record. Otherwise, search also matches fragments of the displayed serial, ignoring ASCII case. Fragments and unknown formats are never converted. Check the ID and serial before acting on entries with similar names.

Combine status with **Filters → Service**, **Owner**, **Source** and **Expires**. Owner and service accept part of a name. Search accepts up to 1,024 Unicode code points. Owner and Service each accept up to 256, both in filters and in Details. Remove any invisible U+FEFF characters from pasted text before searching or saving. The expiry window includes future expirations within the selected number of days. Status, days left and available actions reflect the server time when the page was queried. Reload Inventory to check for changes. Select a column heading to change the order. Names sort naturally, so `host2` comes before `host10` in ascending order. Results are sorted across all pages, with up to 50 records per page. Changing a filter starts again at page one. Use **Clear filters** to return to all unarchived records.

Open **Details**. **Recorded by** identifies the operator on the original record. **Owner** is the optional person or team to contact. **Service** describes what uses the certificate. Neither field grants access or triggers notifications. Both are visible to viewers. Keep secrets out of these fields.

**Step UI** and **Last observed** refer to the latest linked issuance, reissue, CSR signing or issuance with failed key delivery. **Source unknown** means there is no confirmed event. Reading or editing details does not change this time.

If your account changes while editing, reload the page and verify the signed-in account before editing again or restoring a certificate from **Archive**.

Administrators can edit both fields and select **Save details**. To clear a value, leave it blank and save. Close without saving to discard edits. If the record was archived, look in **Archive**. If someone else saved first, review the latest values before making another edit. If the record stops matching, close the dialog and select **Clear filters**. If the save succeeded but the list failed to load, use **Try again** to refresh the list without repeating the save.

## Choose how to deliver the key

Use **Issue Certificate** when Step UI should generate the keypair. Enter the names that clients use and select a lifetime allowed by the CA. **CA default** asks the CA to apply its normal lifetime.

Enter one common name and separate SANs with commas or line breaks. To submit, activate **Issue Certificate**.
Step UI trims leading and trailing whitespace from a new or edited common name.
If Step UI appends a DNS suffix, **Certificate name** shows the name it will send. Step UI adds the suffix to a short name and recognizes both the domain itself and a full name that already includes it.

New requests start with **ECDSA P-384** and the CA lifetime. Administrators can set the initial key type and validity in whole days under **Settings → Certificate Issuance Defaults**. The validity also applies to the **Sign CSR** form. Leave it blank to use the CA lifetime. Both forms allow per-request overrides. Choose **RSA-3072** for systems that require RSA. ECDSA P-256 and RSA-2048 remain available for older clients.

For post-quantum service authentication, select **ML-DSA-44, ML-DSA-65 or ML-DSA-87**. The bundled issuer supports all three. With an external CA, confirm that it accepts ML-DSA CSRs. The service and its clients must support the selected signature algorithm and certificate chain. A classical CA signing an ML-DSA leaf still uses a classical signature. TLS negotiates its key exchange independently of this choice.

| Target | What to use |
| --- | --- |
| Web server that accepts PEM | Download the ZIP. Install `fullchain.pem` with `privkey.pem`. The ZIP also contains the individual leaf, intermediate chain and installation instructions. |
| Appliance that imports PKCS#12 | Select **PFX/PKCS#12 Bundle**, set a password, and import `cert.p12` from the ZIP using that password. The private key is inside the PFX. |
| Device that already has its own key | Open **Sign CSR**. Paste or upload its PEM certificate signing request, select the lifetime, and download the signed certificate and chain. The device keeps its key. |

**Save the issuance bundle before closing or refreshing the page.** While the result is open, you can download the browser copy again. Select public certificate retention when issuing or signing to make the leaf and intermediate-chain PEM available later in Inventory. Administrators can set the retention default in **Settings → Certificate Issuance Defaults**.

For PFX, use a single-line password without trailing whitespace. The exporter cannot encode characters above U+FFFF, including most emoji. Step UI checks the password before contacting the CA.

## Lost signing response

Keep the operation number and select **Check status**. If the result is unknown, do not issue or sign again. Follow [Recovering a signing operation](signing-operations.md) for status checks, manual verification and the API contract.

## If key delivery fails

The CA can issue an active certificate even if Step UI cannot deliver the bundle. Retained public PEM files cannot recover the private key. Before trying again, revoke the **new serial** shown in the error.

If issuance could not be confirmed, check **Inventory**. If the result is missing or unclear, ask a CA administrator to check whether the CA issued a certificate for that request before you retry. If it did and you have no bundle, verify and revoke the new serial. Leave a working original in place.

### Key bundle unavailable

**Key delivery failed** is the status shown alongside the recorded certificate status in **Inventory**. The issue and renew APIs return `code` set to `delivery_failed` and the new `certificate`, including its ID and serial. Search **Inventory** for the new serial and revoke it there. If you cannot confirm the serial in Inventory, ask a CA administrator to identify the certificate in the Step CA that issued it. Verify the serial before revoking it with the step CLI.

### Certificate could not be saved to Inventory

Issue, renew and CSR signing can return `inventory_failed`. Open [Inventory → Operations](signing-operations.md) in a separate tab. Verify the new serial and reconcile missing metadata if possible. For CSR signing, the key remains with its creator. A failed Inventory write alone is no reason to revoke a CSR certificate. For a lost server key, revoke the verified new serial in Inventory or directly at the issuing CA if the record is missing. If the serial is missing, ask a CA administrator to identify the certificate in the issuing Step CA. Verify the serial before revoking it with the step CLI.

### Original certificate

If the original certificate was working, leave it in place after either error. If its own key delivery failed, revoke it separately even if the replacement succeeds.

- If the **original serial** is on record, revoke that serial in **Inventory**.
- If the original serial is missing, ask a CA administrator to identify the original certificate in the Step CA that issued it. Verify the serial before revoking it with the step CLI.

If you still need a certificate after revoking the original, start with **Issue Certificate** because revoked records no longer offer **Reissue with a new key**.

The certificate's `key_delivery` field records `failed` or `prepared` independently of revocation and expiry. It is absent for older records and CSR signing. `prepared` means the server built the bundle. Step UI cannot confirm that a client saved it.

## Download once from a terminal

1. Open Step UI over HTTPS with an HTTPS API endpoint. Select **Prepare a one-time terminal download** before issuing the certificate.
2. Under **Download from a terminal**, select Linux, macOS or Windows (PowerShell). Copy the command and run it on the destination machine. It needs curl 7.83 or later, network access to the endpoint and trust in its TLS certificate.
3. Protect the command and its shell history entry like a password. The first authorized request consumes the download, even if the transfer is interrupted. The backend holds the encrypted ZIP in memory for up to five minutes from issuance. Restarting the backend invalidates the command. If the transfer fails, save the browser copy while the result is still open.

## Renew, revoke or archive

### Replace an active certificate

1. In **Inventory**, match the original by hostname and full serial, then check its expiry. For a server-generated key with working delivery, select **Reissue with a new key**. For a device-managed key, select **Sign a fresh CSR** and submit a new request from the device.
2. If the original shows **Key delivery failed**, select **Review recovery options**. Revoke the original serial promptly and use **Issue Certificate** if you still need a certificate. If the serial is missing, find it in Step CA and use the step CLI to revoke it. **Continue to reissue anyway** opens the form without submitting it. The original can remain active and still needs separate revocation.
3. Review the hostname, SANs, recorded key type and download format. Enter one common name and separate SANs with commas or line breaks. Enter in a name field edits the text. Select **Reissue with a new key** to submit and then save the bundle. The lifetime starts at the last requested number of days, or 0 (CA default) if none was recorded.
4. The replacement gets a separate Inventory record. For a working original, install and test the replacement before revoking the original serial. If delivery of the replacement key fails, follow [If key delivery fails](#if-key-delivery-fails).

### Revoke or archive

If the original CA is unverified or a serial is ambiguous, [check the historical binding](signing-operations.md#install-or-upgrade-to-330) before reissue or revocation. After an interrupted revocation, do not repeat it. Review **Inventory → Operations** and verify with the CA. A local repair only records a proven result.

Select **Revoke** and verify the hostname and full serial before confirming. When Step CA accepts the request, it marks that serial as revoked and blocks further renewal of that certificate. Whether and when clients reject it depends on how they check for revocation.

If Step UI shows the serial as unavailable, identify the certificate in Step CA. Verify its serial and use the step CLI to revoke it.

**Archive** hides an expired or revoked record from Inventory and excludes it from expiry reminders. It does not revoke the certificate. Select **Restore** in **Archive** to return the record to Inventory without changing its expiry or revocation status.
