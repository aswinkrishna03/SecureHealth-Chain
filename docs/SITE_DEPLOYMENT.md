# Phase 1 · Hospital isolation and enrollment

**Release status — synthetic integration testing only.** One site can register a synthetic patient, review professional credentials, record a visit, correct a finding and return both versions to the patient. The identity review and chart match require human judgment. No hospital has approved a clinical pilot.

## Data flow and trust boundaries

```text
Patient, clinician and reviewer browsers
    | hospital HTTPS gateway
    v
One portal writer per institution
    |-- dedicated MySQL schema ........ users, account links, invitations, sessions and audit
    |-- hospital data volume .......... clinical SQLite, reports, consent, registry and wrapped keys
    |-- authorized QR rendering ....... current record reference, hash and transaction reference
    |-- configured ledger ............. record commitment and transaction metadata
    |
    +-- optional local Flower worker reads the same hospital volume
            | approved, protected federation protocol
            v
        Separate coordinator with no hospital volume or site account database
```

The staging template keeps the worker away from the MySQL network and credentials. The worker has access to the hospital volume and its master key. Treat it as a trusted local service. Only a separate node operator should manage the worker. The template does not implement an independent coordinator, an HSM or network policy for a real hospital.

### What changes in site mode

- Set both `SHC_SITE_ID` and `SHC_SITE_STORE_ID` in the process environment. Without them existing unbound installations retain their current deployment model. Never remove these settings to troubleshoot a bound database.
- The site name must match the exact uppercase hospital ID. The store ID is a nonsecret random UUIDv4 unique to this deployment. The site marker and the account, identity and clinical database bindings guard against accidental swaps. These checks depend on trusted storage administrators. Use separate hosts, database grants and keys for the actual security boundary.
- The portal and worker check the same clinical store and wrapped key set. Missing databases, a different binding or a missing active key cause startup to fail. Site mode never seeds public research cohorts, falls back to shared EHR records or launches the multi-hospital coordinator.
- Each patient invitation is linked to one verified email and a local chart reference. Only digests of invitation codes and matching identifiers are stored in the invitation table. Contact details remain in the normal account record. Reference digests are sensitive and may be linkable. Matching is local to this database. Integration with a hospital master patient index remains pending.
- The administrator who submits a hospital, its reviewer and its activation approver must be distinct accounts. Operators must verify these belong to different people. A physician needs independent verification, current credentials, a verified affiliation and an active site. The registry is rechecked on use. CMO authority is separate from medical credentials.
- Record sharing begins off. The existing treating doctor and audited emergency exceptions continue under Option A. Research consent is independent. An authenticated clinician must confirm the correction reason and the version being edited. A stale request gets HTTP 409. This confirmation is an application audit event. A legally recognized digital signature has not been implemented.

## Reproduce the checks

Use a clean checkout with the repository Python dependencies, Node and a MySQL 8.4 distribution. The integration command accepts a MySQL installation directory containing the server executable. It creates a temporary server bound to loopback on a free port and never uses the installed service's data directory. Run as a normal user.

```text
python backend/test_site_scope.py
node scripts/test_site_ui.js
python scripts/test_site_mysql.py --mysql-basedir <MySQL-8.4-installation-directory>
```

The integration runner uses separate source copies, MySQL schemas, application accounts, keys and clinical files. Both sites use matching synthetic emails and chart references to check isolation. It tests the HTTP handlers, a second local reader and a separate Flower process. Its ledger endpoint is deliberately offline so an unanchored record stays visible. A separate Ganache test checks receipts. This does not demonstrate a full federated round or a clinical deployment.

## New-volume staging runbook

**Never target an existing installation.** This release ships no migration for previously shared MySQL accounts, identifiers, clinical files or historical keys. Do not invoke provisioning after a restore, partial deployment or key loss. Preserve every component and investigate first.

1. Allocate an empty database, a new hospital volume and a protected QR directory. Use a distinct host or isolated environment for each institution. Keep SQLite on local disk. Run one portal writer only. The worker must use that same local volume. Keep all of it separate from the coordinator.
2. Generate the unique store identifier with `python -c "print(__import__('uuid').uuid4())"`. Keep it in the site inventory. Use an uppercase ID such as `HOSP-NORTH`. Bind the worker's `HOSPITAL_ID` to this ID.
3. Supply deployment settings from protected operator secrets. The Compose template needs `SHC_SITE_ID`, `SHC_SITE_STORE_ID`, independent random `MYSQL_PASSWORD` and `MYSQL_ROOT_PASSWORD`, distinct persistent `KMS_MASTER_KEK` and `MFA_ENCRYPTION_KEY` with at least 32 random bytes each, the approved `GANACHE_URL` RPC endpoint, `PUBLIC_BASE_URL` as an HTTPS origin, and `CLAMAV_HOST`. Set `SHC_SITE_PORT` if the default loopback port 5080 is in use. Keep secrets out of Git, shell history, screenshots and logs. Do not use environment files intended for local demos.
4. Review the template in a disposable environment with Docker Compose v2. The template binds only to loopback. Place the hospital's authenticated HTTPS gateway in front of it before allowing browser use. The site CLI reads the process environment. It does not load a development .env file.

```sh
docker compose -f docker-compose.site.yml config --quiet
docker compose -f docker-compose.site.yml up -d mysql
docker compose -f docker-compose.site.yml run --rm --build portal python backend/services/site_scope.py --provision
docker compose -f docker-compose.site.yml run --rm portal python backend/services/site_scope.py
```

5. Use temporary, operator-injected `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD` for the one-time schema and initial administrator bootstrap. Remove those variables afterward. The following commands pass names only. The two interactive administrator commands grant full site administration and belong to two separate authorized staff members.

```sh
docker compose -f docker-compose.site.yml run --rm -w /app/backend -e BOOTSTRAP_ADMIN_EMAIL -e BOOTSTRAP_ADMIN_PASSWORD portal python -c "from services.db_service import db_service; assert db_service.probe_database()"
docker compose -f docker-compose.site.yml run --rm portal python backend/manage_site.py --add-admin
docker compose -f docker-compose.site.yml run --rm portal python backend/manage_site.py --add-admin
docker compose -f docker-compose.site.yml up -d portal
```

6. Set up MFA. Each administrator must sign in separately. Register the site using the exact site ID, institutional evidence and a public node address. A second administrator uses **Independent credential review** with a decision reason, evidence reference and expiry. A third activates the site. A replacement of institutional evidence starts review again. Never paste a private key into these forms.
7. Add a clinician with their actual registration evidence in approved environments. Use clearly synthetic fixtures for engineering tests. A different reviewer verifies both registration and affiliation. A suspension takes effect on the next protected request. Confirm the active directory and audit history. Manual review is recorded as manual. The authoritative API path fails when no provider is available.
8. Under **Patient enrollment**, confirm the hospital chart and email, then issue the 30-minute code. Deliver it privately. Reissue invalidates the older code. The code disappears from the operator screen after 60 seconds. The patient enters it during registration and decides whether to share their record. Check that unrelated clinicians cannot read the chart after withdrawal.
9. In a synthetic workflow, create an encounter, submit a correction with a reason, confirm the patient sees versions 1 and 2, then try to save a stale version. Confirm an unavailable ledger leaves the record locally available with a pending or review status. A successful database save alone cannot prove an anchor.

### Federation and recovery limits

The optional `federation` profile requires an approved `FL_SERVER_ADDRESS` and a private, read-only `SHC_SITE_CLIENT_DIR` outside the checkout. Provision a public CA, that hospital's client certificate and key, its node-only signing file and the public CKKS context. Keep the CMO key with the independent signer, the CKKS secret with the custodian and the CA and server keys off the worker. Do not start federation until coordinator trust, certificate registration, model approval, scanner, regional policy and data-use reviews are complete.

The existing full readiness check still expects coordinator TLS material and model checks. A segregated site may report HTTP 503. **Never copy a coordinator private key onto a site to clear this check.** Separate deployment-specific readiness checks and verified multi-host operation remain release gates. A responding health endpoint only shows that the process is alive.

See [Phase 2 clinical writes and recovery](PHASE2_RECOVERY.md) for the durable delivery queue and offline, encrypted backup drill. Restores use a new database and volume. Startup stays blocked until independent reconciliation. Live cutover, multi-host recovery and migration from older installations remain outstanding.

## Decision before the next phase

Use synthetic data only. The institution must approve the intended workflow, data flow, operators, identity evidence policy and stop criteria. Still required are trusted clinician signing, a real external registry where mandated, independent security and privacy assessment, multi-host disaster recovery, device and accessibility review, operational monitoring, interoperability and applicable clinical and regulatory validation. No availability, security or clinical guarantee follows from these automated tests.
