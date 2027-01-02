# Integration fixes after 6763cac

Use this update with the GitHub main revision `6763cac`. It already contains the earlier Phase 1 and 2 snapshot. Avoid applying those older patches again. The tests use synthetic identities, appointments, prescriptions, laboratory orders, charts and reports.

## Rollout notes

1. Test on a private staging copy with a verified backup. Reserve the normal database migration window. The application adds a nullable `user_sessions.last_activity_at` column and a patient appointment index. Existing session rows age from their creation time until their first successful request. Older inactive sessions may require sign-in again. Absolute expiry still applies.
2. Set `SESSION_IDLE_TIMEOUT_SECONDS` consistently for all portal workers. The default is 1800 seconds. Session activity now uses the MySQL clock across workers. Password changes invalidate sessions, reset tokens and pending MFA challenges in the same database transaction. A successful browser change sets a new cookie. A bearer client without browser headers gets a replacement token in the response. Never log it.
3. The site operator can create a pharmacist or laboratory technician using the interactive commands below. Verify affiliation and role with the institution first. These accounts are entered as verified by that operator. This flow does not perform external credential verification. The existing administrator command is unchanged.

```sh
python backend/manage_site.py --add-staff pharmacist
python backend/manage_site.py --add-staff lab_tech
```

Confirm the site is active, enroll MFA, and test role access before use. The account's hospital, role and verification status are checked on access. The pharmacy sees shared prescriptions and the laboratory sees shared orders. Neither role may create a prescription or order, or use a clinician's emergency exception. To deprovision, revoke the site's verified staff assignment and outstanding credentials through approved account administration. An automated staff directory and a complete operator revocation UI remain outstanding.

4. Scheduling checks both participants' active visits for overlaps, including across midnight. Adjacent visits are allowed. Pending and suspended clinicians are excluded from new bookings. Existing appointments with a suspended clinician still require review and reassignment.
5. The clinic panel requires an explicit patient choice and clears stale data after failed refreshes. The API checks consent when writing appointments, prescriptions and laboratory results. An integrity mismatch blocks a prescription status change. A warning override requires an actual boolean and a written explanation. The portal identifies the medication review source. A configured service needs HTTPS without redirects. In staging and production a failed configured check stops the save. Without a provider the local helper remains available for engineering tests. A provider response alone supplies no licensing or clinical validation.
6. Build and test the container on a Docker host. Both the production requirements and the WSGI entry point are included in the build context. WSGI takes the site maintenance lock, checks persistent storage in protected modes, bounds the request body before reading, and propagates worker startup failures. Keep the single-worker site configuration. Leave API rate limiting enabled in protected modes.

## Reproduce the checks

Use a new, isolated checkout with Python 3.11, the repository dependencies, Node 20 or later, MySQL 8.4 and Ganache. Avoid live credentials and production volumes. The MySQL test respects the API rate window and can take several minutes. The Ganache command deploys to its own local node. Replace the example installation paths.

```sh
python backend/test_phase3_infra.py
python backend/test_phase4_clinical.py
python backend/test_portal_safety.py
node scripts/test_clinic_ui.js
python scripts/test_site_mysql.py --mysql-basedir /opt/mysql
python scripts/test_anchor_ganache.py --ganache-module /opt/node_modules/ganache
```

See [site setup](SITE_DEPLOYMENT.md) and [recovery](PHASE2_RECOVERY.md). The automated checks cover local workflow behavior, isolated recovery, and separate ledger tests. The release still needs a real image build, deployment and rollback rehearsal, device testing, load testing, independent security review, and hospital approval. Production trust services, external registries, interoperability, and clinical evaluation must be verified independently.
