# Phase 2 · Clinical writes and recovery

**Use synthetic data only.** The hospital portal now saves records independently of ledger availability. Recovery is an offline exercise that ends in quarantine. An approved cutover, a managed signing service and multi-host disaster recovery still need separate validation.

## What a successful save means

The hospital database is authoritative for the chart. With one portal writer per hospital, a single SQLite transaction covers the clinical row, version, local audit event and delivery request. The write rechecks sharing consent under the same lock. Existing treating-doctor and emergency access rules still apply. Consent changes and emergency grants have local audit events. The separate MySQL activity log is outside this transaction.

- An authorized caller can send an `Idempotency-Key` header on `POST /api/ehr/create`, `/api/ehr/update`, `/api/fhir/import` and `/api/patient/reports/upload`. Use a random key matching `[A-Za-z0-9._:-]{8,128}` for each distinct submission. Keep the same key and JSON payload when the response is lost. Reusing a key for different content or a different operation at that site as the same actor returns HTTP 409.
- The portal keeps the latest unfinished submission for each path in tab memory. A successful response or changed payload replaces the key. Closing or reloading the tab loses that memory. Check the chart before re-entering an interrupted submission. Legacy clients that omit the header have no retry guarantee.
- Site corrections require `expected_version`, a reason in `change_note` and explicit `confirmed: true`. A stale correction returns HTTP 409. Reload the chart and resolve the difference with the author. Replaying an already saved correction returns its original version.
- An authorized QR request renders the current reference on demand. Lists show the last confirmed result for journaled data after checking the local digest. Use **Verify** to check the current ledger. The system does not resubmit historical records automatically.
- FHIR imports stay local. External patient matching, units and clinical validation remain separate release requirements. A patient-uploaded report stays local until a clinician completes review. Clinician uploads enter the queue after validation and scanning. Research consent remains independent.
- Each report is encrypted and flushed to an exclusive file before its metadata becomes visible. A failed database write rolls back its journal entry. A process or storage failure can leave an unreferenced encrypted file. Reconcile the upload directory against the report metadata and legal holds before authorizing any cleanup.

## When the ledger is unavailable

The portal starts the background worker. It polls about every three seconds, claims a version for 120 seconds and schedules up to eight attempts with exponential delays starting at five seconds. It checks the stored version and the configured deployment, looks for an existing mined registration and saves the transaction reference. Confirmation requires a successful receipt in the expected block with matching contract call, version, digest, hospital and clinician reference. An older confirmation cannot replace a newer chart version.

Open the administrator's hospital panel, select the site and refresh the queue. The API is `GET /api/admin/anchors?hospital_id=HOSP-NORTH`. Counts cover all journaled writes. The first 100 unresolved jobs are shown with review items first.

| State | Operator action |
|---|---|
| Local only | Check import or report-review status. A successful local save gives no ledger assurance. |
| Pending | Leave the saved chart in place. Check node availability and queue age. Avoid another clinical submission. |
| Review needed | Check the approved chain ID, contract, registry, clinician status and transaction history. Resolve the cause before retrying. |
| Confirmed | The worker previously checked the receipt. Use explicit verification before relying on a current match. |
| Audit mismatch, conflicting event or content mismatch | Pause affected processing and preserve the store, logs and receipt evidence. Escalate for independent reconciliation. |

The **Retry** control requests `POST /api/admin/anchors/retry` with `hospital_id`, `record_uuid` and integer `version`. The request is audited. The server rejects a changed pinned deployment, a broken audit chain and conflicting receipt or content evidence. A missing deployment must be supplied and independently checked before retry. An outage after network submission can leave an unmined transaction with an unknown hash. Reconcile it with the node operator. The registration lookup covers mined events and requires access to historical logs. It cannot guarantee exactly one network submission.

The local event chain checks internal consistency. Independent append-only storage and external checkpoints are outstanding. The local Ganache test uses the development registry sender. A clinician reference in an event does not constitute a clinician signature. Approve protected signing, key custody, metadata disclosure and network governance before using a shared ledger.

## Offline backup and restore drill

Use a [bound site](SITE_DEPLOYMENT.md), Python 3.11 or later, the repository's dependencies and a protected workstation with a private encrypted scratch volume. The tool uses temporary plaintext files during export and verification. Set the process temporary directory to that volume. Allow room for the archive, temporary copies and the restored store. Use a filesystem that supports hard links to publish the archive.

1. Record the approved code revision, site and store IDs, active key versions, deployment manifest, latest journal position and recovery objectives. Stop the portal, worker and management jobs. Freeze all writers, including direct SQL access. Keep MySQL running. An exclusive site lock refuses snapshots while cooperating processes are active.
2. Inject the site's `SHC_SITE_ID`, `SHC_SITE_STORE_ID`, environment mode, `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_DATABASE`, `MYSQL_USER` and `MYSQL_PASSWORD` into the recovery process. Use a dedicated non-root account. Supply the exact original `KMS_MASTER_KEK` and `MFA_ENCRYPTION_KEY`, plus a separate random `BACKUP_ENCRYPTION_KEY` from operator custody. Use three distinct high-entropy secrets of at least 32 characters each. Keep them out of command lines, logs, the repository and the archive directory.
3. Run from the checkout root against the original mounts. Replace the example paths with private paths outside the source volumes. Use a new filename every time.

```sh
python backend/site_recovery.py backup /vault/north-001.shc
python backend/site_recovery.py verify /vault/north-001.shc
```

The snapshot includes the site marker, clinical and identity databases, consent, versions, reports, wrapped keys, jobs, local audit, account tables and available QR, model and deployment artifacts. It uses SQLite snapshots and a consistent MySQL read. Sessions, reset tokens and MFA challenges are excluded. Invitation tokens and recovery code hashes are cleared. Preserve infrastructure configuration, original secrets, certificates, private keys, registry node history and external services separately under approved controls.

The archive uses AES-256-GCM. Verification authenticates the archive before extraction and checks the manifest, site binding, SQLite integrity and foreign keys, wrapped keys, clinical content and versions, report integrity, journal links and local event chain. It does not contact a live chain. Retain a separate protected, immutable copy and an independent key recovery process.

4. On the isolated recovery host, prepare a **new empty** MySQL schema with a different name. Use credentials with access to that target and restrict all client traffic. Supply the original site settings and keys. Choose a directory that does not exist. Never point the recovery tool at a live volume.

```sh
python backend/site_recovery.py restore /vault/north-001.shc --into /recovery/north-001 --schema recovery_north_001
```

5. Confirm the restored data contains `.restore-pending` and the MySQL binding component is `recovery_hold`. Leave both in place. On any error, preserve the partial targets in isolation. Never run provisioning against them. Use fresh targets for another drill.
6. Compare user and chart counts, last versions, consent withdrawals, suspensions, emergency grants, legal holds, encrypted files, key versions, queue positions and confirmed receipts against independent evidence. Reconcile changes since the snapshot, including credentials and revoked permissions. Record elapsed time and potential data loss. Arrange independent approval, credential recovery, rollback and a supervised cutover exercise. The CLI has no automatic release or promotion command.

## Reproduce the engineering checks

Run in a disposable checkout with the Python dependencies, Node, MySQL 8.4 and a local Ganache module. Substitute local installation paths in the final two commands.

```sh
python scripts/test_clinical_journal.py
node scripts/test_sync_ui.js
node scripts/test_ledger_ui.js
python scripts/test_site_mysql.py --mysql-basedir /opt/mysql
python scripts/test_anchor_ganache.py --ganache-module /opt/node_modules/ganache
```

The MySQL runner uses two logical hospitals sequentially on one machine and a deliberately unavailable ledger. It exercises real HTTP handlers, separate stores, key rotation and quarantine restores. The Ganache runner separately deploys the registry on loopback, interrupts delivery and checks mined transactions. Small synthetic fixtures cannot establish production recovery time, throughput, cross-host failover, live scanner operation or clinical readiness.
