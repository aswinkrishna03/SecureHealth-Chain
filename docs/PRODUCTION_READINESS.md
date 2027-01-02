# SecureHealth Chain · Production readiness review

**Release decision — keep real patient data and clinical decisions out of this build.** The application is suitable for an engineering demonstration and controlled integration tests with synthetic records. The next milestone is a reproducible, two-site staging exercise. The first institutional pilot should cover a narrow records workflow with a documented fallback and human oversight. Model-based screening and federated training need separate approvals.

**Scope.** I reviewed the active Python portal and its storage, deployment, identity, clinical import, blockchain and training paths against Git commit `7ecf3ef` plus local changes in `feature/portable-bootstrap`. I assumed India as the initial launch jurisdiction because the project references ABDM, NMC and CDSCO. Neither the intended clinical use nor a hospital partner has been confirmed. This is an engineering review with selected runtime tests. Independent security assessment, legal advice and clinical evaluation are still required.

**Engineering update.** The findings below describe the original review. See [Phase 1](SITE_DEPLOYMENT.md) for site isolation and [Phase 2](PHASE2_RECOVERY.md) for local transactions, the ledger queue and isolated restore drills. The numbered priorities below include organizational approvals and do not correspond one-to-one with code deliveries.

## 1. What the evidence actually establishes

| Check | Result | Meaning |
|---|---|---|
| Pre-existing portal, port 5000 | Readiness 200. Database, ledger, model hash and TLS file flags true. Demo seed off. | The existing process answered a limited probe. The default local services were XAMPP MariaDB 10.4.32 and Ganache with four hospital registrations. Its code and private deployment state were left unchanged. |
| Clean checkout against default ports | Setup check exited 1. Nine tables, four registrations, four blocked identity matches. | The clean tree has no original private configuration or certificates. Recover the correct site material and reconcile under change control. Never issue replacement identities just to make a check green. |
| Updated portal, port 18644 | Health 200. Readiness 503 with model issue “missing”. Database, registry, TLS file and certificate checks passed. | This is the reviewed local build. Oracle MySQL 8.4.13 runs on 13316. The isolated Ganache RPC runs on 17555. No production scanner is required in this development environment. |
| Accounts and learning | One local administrator, zero registered hospitals. Sign-in issued a persistent MySQL session. Protected API access changed from 401 to 200 to 401 after logout. Flower launch returned 400. | No active verified training participants. No full real-hospital training round or clinical workflow was demonstrated. Fresh local certificate pairs do not grant clinical privileges. |
| Ledger | Chain 1337. Deployment receipt status 1 in block 1. Manifest matched the canonical 27-function ABI. Registry code and selected read methods were checked. | A separate disposable chain confirmed a successful versioned EHR transaction, a status-0 revert and unconfirmed status while offline. This says nothing about consortium governance or performance. |
| Portability | Real default and override bind tests, PowerShell dry run, POSIX shell syntax check, temporary source-only dry run, bootstrap repeat check with 15 of 15 protected files unchanged. | macOS and Linux installation, native mobile devices, Docker image builds and physical hospital sites were not exercised. |

The 200 and 503 responses belong to different installations. Neither status establishes that care can be delivered safely. A reproducible release should identify the exact code commit, image digest, schema version, deployment ID, model version, registry deployment and site configuration version without exposing credentials.

## 2. Six issues to resolve before accepting patient information

### 1 · Make the hospital boundary real

**Evidence.** `backend/server.py` calls `hospital_db_manager` directly. `backend/services/hospital_db_manager.py` opens SQLite files on the caller's filesystem. In `docker-compose.staging-2hospitals.yml`, the hospital containers have distinct volumes. The central portal has its own data volume. A clinician saving through central can therefore write to a different store from the one used by the hospital's Flower client. Separate containers alone do not establish which record is authoritative.

**Work.** Choose one source of truth per hospital. Keep its clinical database, attachments and decryption keys behind a hospital service. Route clinician and patient actions to that service using a verified site assignment, signed short-lived authorization, mTLS and local policy checks. Central should retain the minimum routing, identity and audit metadata necessary. For a one-hospital pilot, run the portal and clinical store inside that site's boundary first. Do not solve the split by mounting every hospital's database and keys centrally.

**Release test.** Create a synthetic record at A. A's clinician, the authorized patient and A's approved data pipeline must agree on the version. B cannot retrieve it, enumerate it or use it for training. Taking A offline must never cause a new substitute database to be created centrally. Record evidence for revoked access and emergency access.

### 2 · Establish patient identity and current professional authority

**Evidence.** `/api/auth/register` matches a hospital name. A name selection cannot establish a relationship with an institution or identify an existing patient chart. `backend/services/identity_registry.py` defaults to an unconfigured external registry adapter. The updated portal checks active institutions and clinical privileges in protected modes, collects onboarding evidence and keeps CMO appointment separate. The current front end does not complete every verification, renewal, revocation and appeal step.

**Work.** Use an approved identity-proofing or hospital invitation flow. Bind a local patient identifier to an authoritative institutional ID, with manual resolution for duplicates and mismatches. Implement independent evidence review with two distinct people for high-impact approvals. Use hospital SSO where available, require strong MFA for privileged staff, and test recovery and deprovisioning. Use authorized NMC, State Council and ABDM integrations where applicable. Retain verifiable manual review records while external checks are unavailable. Re-evaluate access on each protected workflow, including existing sessions.

**Release test.** A pending account cannot read records. A suspended clinician loses access during an existing session. An expired affiliation, cross-site assignment and unauthorized CMO action are rejected and audited. A patient cannot claim an existing chart by supplying a matching name. Recovery cannot silently restore revoked authority.

### 3 · Prevent wrong-patient or wrong-unit imports

**Evidence.** `backend/services/fhir_service.py::parse_fhir_bundle_to_ehr` extracts selected LOINC values and a conclusion. The import handler checks the chosen patient's hospital, but the parser does not require every Observation and DiagnosticReport to resolve to that same patient. It converts numerical values without enforcing the expected UCUM unit and collapses repeated observations into one dictionary entry. The incoming name can supersede the local display name. These are material clinical data-integrity risks.

**Work.** Keep external import out of the pilot until patient matching, subject references, profile validation, units, timestamps, provenance and duplicate handling are enforced. Preserve multiple measurements. Quarantine ambiguous inputs for clinician review. Reject non-finite numbers and unsupported conversions. Preserve the local chart identity and retain an access-controlled copy of the original source when permitted. Test the applicable [ABDM FHIR profiles](https://nrces.in/ndhm/fhir/r4/6.0.0/) against the partner's actual implementation guide and sandbox.

**Release test.** Run a curated corpus with mixed subjects, conflicting identities, repeated measurements, unexpected units, unknown codes and invalid timestamps. Only correctly linked, clinically reviewed data may enter a chart. Re-importing the same bundle must not duplicate a record.

### 4 · Make record storage reliable across crashes and retries

**Evidence.** In `backend/server.py`, the EHR create and update paths submit an anchor before completing hospital storage. QR generation, the clinical write and the central audit are separate operations. A successful chain write can outlive a failed local write. A retry can produce a second record. The new status checks distinguish a confirmed anchor, a local-only record and an unavailable receipt. They do not reconcile interrupted writes automatically.

**Work.** Use an atomic local transaction for the clinical version, audit intent and an outbox entry. Return a durable record ID and accept a client idempotency key. A worker can submit the commitment, check the expected network, contract, receipt, version and digest, then persist the result. Provide retry limits, reconciliation, an operator queue, and a corrected-version workflow. Keep record access authorization independent of ledger availability. Define explicitly when offline care or local-only writes are allowed. Obtain privacy review of all immutable metadata before using a shared chain.

**Release test.** Interrupt processing before and after each durable step. Replay a request after a timeout. Exactly one clinical version must remain, every action must be attributable, and no failed transaction may be called verified. Benchmark the record list, which presently performs per-record receipt lookups.

### 5 · Replace workstation trust with managed operations

**Evidence.** `backend/services/key_manager.py` provides local envelope encryption. `fl_core/common.py` supports locally generated CA and CKKS material. The staging custodian command prints a standby message. `fl_core/flower_server.py` can create an in-process custodian. The coordinator's actual separation from secret material has not been demonstrated. The new TLS check validates a direct issuer, validity period and matching server key. It does not test an end-to-end hospital handshake, certificate revocation or an intermediate CA chain.

**Work.** Use separate managed key identities per institution, independently operated PKI, rotation, revocation and recovery. Keep signing keys and the decryption service outside the central process. Deploy the required Linux SQLCipher configuration or an approved equivalent, encrypt uploads, volumes and backups, and confirm key separation. Run ClamAV with signature update monitoring, real scan tests and an encrypted quarantine workflow. The readiness PING checks daemon response only. Decide whether a consortium ledger is justified by the hospitals' governance needs. If so, document members, signer custody, finality, node failure handling and contract upgrade approval.

**Release test.** Rotate a key without losing access to older data. Revoke a hospital certificate and confirm rejection over mTLS. Demonstrate no local key fallback in a protected environment, an unavailable scanner blocking uploads, and recovery under dual control. Have independent reviewers verify the operational separation.

### 6 · Prove recovery and safe service operation

**Evidence.** `backend/services/backup_service.py` backs up one SQLite database. The test suite demonstrated authenticated restore in an isolated fixture. A complete restore of MySQL, site databases, uploaded files, identity and governance stores, model artifacts, keys and ledger history has not been shown. `docs/BACKUP_AND_RECOVERY.md` explicitly lists unbenchmarked recovery targets. The active HTTP handler still uses Python's [development-oriented HTTP server](https://docs.python.org/3.11/library/http.server.html).

**Work.** Preserve the service layer and incrementally move HTTP handling to a maintained production runtime behind TLS termination. Set bounded request concurrency, database pools, timeouts and rate limits shared across replicas. Move background tasks to durable workers with leases. Replace startup schema modifications with reviewed migrations. Add structured, redacted telemetry, actionable alerts, audit retention, on-call ownership and incident procedures. Agree recovery time and data loss limits with each hospital. Keep immutable backups off-site and separate from recovery keys.

**Release test.** Restore an entire synthetic installation to new infrastructure. Reconcile record versions, reports, approvals, consent, identities, keys and audit events. Measure recovery time and data loss. Demonstrate rollback of a failed application and schema upgrade while preserving new records. Obtain hospital sign-off on downtime procedures.

## 3. Two additional decisions before enabling research or clinical features

### Federated learning and cryptography

`fl_core/run_flower_network.py` launches the coordinator and clients as local subprocesses by default. A real deployment needs an agent at each site, a stable private address, authenticated scheduling and a supervised service that survives a coordinator restart. Each agent should read only that site's approved dataset. Document whether the privacy guarantee applies to a patient or to an individual observation. Confirm cumulative budget accounting across repeated rounds, retries and withdrawals. Keep the existing consent, mTLS, differential privacy, CKKS and CMO signature checks.

The proposed production architecture needs an independently operated aggregate-decryption service and threshold key custody. Demonstrate the real trust boundary on separate hosts. Verify that a missing CMO decision, expired credential, withdrawn research consent, inadequate quorum and failed registry receipt prevent release of a model. Check that interrupted jobs can be reconciled without publishing twice. Do not copy a development model or relax a gate to obtain a green status.

**Decision for the pilot.** Keep training and screening disabled for patient care. Separate the portal's core readiness from per-feature readiness. A model outage should pause screening without unnecessarily denying access to otherwise safe clinical records. A missing identity or database service should prevent protected operations. A scanner outage should block uploads. Define and test the behavior for each dependency in an approved downtime plan.

### Clinical validation and regulatory applicability

`fl_core/risk_model.py` checks artifact integrity and provenance. `fl_core/diabetes_model.py` describes a separate research model. Neither a matching model hash nor an internal accuracy number establishes patient benefit. Specify exactly what prediction is made, for whom, over what time horizon, and which decision could change. Define excluded populations, missing-data behavior and how a clinician can disagree with a result.

Before a clinical-use decision, obtain clinical governance and ethics review. Predefine performance thresholds and the harms of false positives and false negatives. Test patient-level separation, external hospitals, calibration, subgroup performance, uncertainty, missing data, drift and rollback. Start with a silent prospective evaluation under an approved protocol. Require the clinical lead to decide whether further trials and authorization are necessary. Use the [WHO considerations for AI in health](https://www.who.int/publications/i/item/9789240078871) to structure the evidence package.

For an India launch, have counsel and the hospital privacy lead identify each data use, accountable entity, legal basis, notice, consent or other authorization, retention period, correction procedure, grievance route and incident notification obligation. Assess the [MeitY DPDP enforcement timeline](https://www.meity.gov.in/documents/act-and-policies/enforcement-timeline-for-the-dpdp-act-2025-gDOxUjMtQWa) against the actual launch date. Review whether the software's intended purpose brings individual functions within [CDSCO medical device software guidance](https://www.cdsco.gov.in/opencms/export/sites/CDSCO_WEB/Pdf-documents/Guidance-document-on-Medical-Device-Software-under-MDR-2017.pdf). Treat ABDM interoperability, professional verification, privacy compliance and device approval as separate workstreams. For US involvement, first determine whether the organization is a [HIPAA covered entity or business associate](https://www.hhs.gov/hipaa/for-professionals/covered-entities/index.html). Do not advertise a blanket certification.

## 4. What changed in this build and how to deploy it safely

| Area | Changes made | Still to prove |
|---|---|---|
| Portal | Eight scrollable dialogs, keyboard focus handling, wrapping controls, touch sizing, responsive hospital table, empty-directory guidance, storage-disabled handling and honest pending states | Real browser engines, assistive technologies, long data and end-to-end role workflows |
| Onboarding | Required hospital evidence, public node address, doctor council and evidence fields. Removed the attempt to grant CMO status at account creation. Protected modes restrict patient signup to active institutions. | Independent identity review, patient matching, complete practitioner renewal and suspension workflows |
| Access | HTTPS-only configured browser origins in protected modes. Current clinical privilege checks. Explicit boolean decisions. No startup role refresh from cached users. Database lookup failure no longer signs in via a cached email account. | Independent review of every route, connected-device sessions, SSO, privileged MFA, revocation and emergency access |
| Record integrity | New EHR, imported EHR and report IDs use full UUIDs. Creating an existing EHR ID is rejected. Existing short IDs remain readable. Receipt checks distinguish pending or local data from a mined version. | Transactional outbox, concurrent version control, authorized reconciliation, high-volume benchmarks |
| Runtime | TLS identity checks and required ClamAV PING in readiness, protected API database checks, proxy upload limit aligned to 8 MiB JSON framing. Backup SQL file URI encoding handles special characters. | Real scanner definitions and scan results, managed CA hierarchy, load tests, full recovery drills |
| Deployment | Docker context allowlist, persistent central data and QR volumes, dedicated SQL account configuration, explicit container variables, staging scanner network, sanitized forwarding at the Nginx edge | Actual image build, volume ownership, service DNS, secrets delivery, health probes, upgrade and rollback on Linux |

### Migration precautions

1. Keep development and staging on different networks and in separate directories. Preserve original configuration, hospital records, QR files, upload stores, certificates, identity bindings and wrapped keys. Test on a disposable copy with synthetic data.
2. Never replace a running container before locating and backing up the current data in its writable layer and named volumes. New volumes do not migrate old files. Confirm restore and permissions before cutover.
3. For Compose, supply a dedicated non-root SQL account through `SHC_MYSQL_USER` and `MYSQL_PASSWORD`. Supply `MYSQL_ROOT_PASSWORD` to the database container only. Provision grants explicitly for existing MySQL volumes. Configure a reachable `GANACHE_URL` and verify the chain and contract against the intended environment. Never send a development wallet to production. Review the environment allowlist for site-specific settings.
4. The build allowlist excludes local datasets, model JSON, runtime stores and private certificates. Supply approved model artifacts, PKI material and an environment-specific public deployment manifest through controlled deployment configuration. Use an external secret store. Inspect every final image and layer for unintended files. Review [Docker build context behavior](https://docs.docker.com/build/concepts/context).
5. The two-hospital setup has separate identities. The older four-node development Compose file still shares a certificate volume. Do not use that topology for institutional key separation. The staging custodian is a placeholder. The standard setup currently expects the operator to provision services and the contract.
6. Run both Compose configurations through CI and boot a real staging stack. Confirm Nginx, scanner, registry, MySQL and both site agents can communicate only where intended. Check the proxy trust boundary and restrict direct access to the backend. Verify external HTTPS and camera permission behavior. Ensure the site supplies an approved, audited way to provision its first administrator. No default admin credentials are shipped.

## 5. Device compatibility

I checked the real login and registration forms in the in-app browser. Seven dashboard sections were rendered together in a separate static layout fixture containing synthetic values. The fixture exercises layout, not authorization or synchronization. The test checked horizontal fit at the following CSS pixel dimensions.

| Form factor | Viewports |
|---|---|
| Phone, portrait | 320×568, 360×800, 390×844, 430×932 |
| Phone, landscape | 568×320 |
| Tablet | 768×1024, 820×1180, 1024×768 |
| Laptop and desktop | 1280×720, 1440×900, 1920×1080 |

**Results.** The tested forms and dashboard sections had no page-width overflow. Before the fix, the top of the create-record dialog was 101 pixels above the viewport and the model dialog began 143 pixels above it. At 320×568, all eight dialogs now start on screen, take keyboard focus and provide scrolling when needed. The two previously clipped dialogs start 12 pixels from the top.

**Remaining device work.** Test real iOS Safari, Android Chrome on a low-memory phone, iPad Safari, and supported desktop Chrome, Edge, Firefox and Safari releases. Test screen rotation, the software keyboard, 200% text, 400% zoom, keyboard-only operation, VoiceOver, TalkBack, NVDA, high contrast and reduced motion. Exercise long names, multiple scripts and large records. Test file picker, camera permission denial, QR scanning, interrupted uploads, session expiry, browser Back after logout, mobile backgrounding and offline recovery. Verify no private data remains visible after sign-out on shared devices. Use [WCAG 2.2](https://www.w3.org/TR/WCAG22/) as the accessibility acceptance reference.

Publish a tested browser and device support policy. A phone accesses the portal through an approved HTTPS hostname. A phone's loopback address points to the phone. Do not expose the development server to a hospital LAN as a substitute for a secure deployment.

## 6. Recommended execution order

These are proposed engineering priorities. A phase ends when the evidence is accepted, not on a calendar date.

| Order | Accountable owner | Deliverable and exit evidence |
|---|---|---|
| 1. Define one safe workflow | Product lead, clinician and privacy lead | Approve the intended use and an explicit data-flow diagram. Choose one synthetic patient registration, authorized encounter, signed correction and patient retrieval journey. Keep prediction, external imports and training out of the initial pilot. |
| 2. Resolve ownership and clinical access | Backend and hospital IT | One canonical store per hospital, site-bound identity, consent and revocation tests, patient matching, full audit event chain. Demonstrate isolation across two independent sites. |
| 3. Make writes recoverable | Backend and operations | Atomic versioning, durable queue, retry and reconciliation tests for database, storage, ledger and network failures. Restore a complete deployment in the agreed recovery window. |
| 4. Build a reproducible environment | Platform and security | Pinned, reviewed images, dependency inventory, managed secrets, separate PKI, production runtime, malware scanning, monitoring and change controls. Prove deployment and rollback from an empty Linux host. |
| 5. Validate with users | QA, accessibility lead and clinicians | Device matrix, realistic concurrency and patient volumes, interrupted workflows, usability observations and signed UAT. Track p95 latency, error rate, job age, pending anchors and restore duration against agreed service objectives. |
| 6. Authorize a limited pilot | Hospital governance, security and legal | Independent security verification with a documented [OWASP ASVS](https://owasp.org/projects/asvs) scope, privacy and incident review, partner approvals, training, support cover, downtime runbook and stop criteria. |
| 7. Release optional features separately | Interoperability, ML and clinical safety leads | Signed import conformance results, independently validated models, cross-site training and privacy evidence, and feature-specific launch decisions. |

**Stop criteria.** Any wrong-patient display, unauthorized cross-site access, unexplained record change, missing approval, loss of auditability, inability to restore, or unreviewed model output influencing care should pause the affected workflow. Preserve evidence and revert to the hospital's approved downtime process.

## 7. Test record and limits

- Python syntax and both JavaScript syntax checks passed. Nine portal safety tests, three checked-screening tests and five bootstrap tests passed. The ledger UI test passed.
- The remediation, product platform, Phase 16 and Phase 17 suites ran in temporary source copies isolated from the live SQL and Ganache ports. The product suite needed an explicit database fixture after lazy hospital creation. The initial Phase 16 test copy lacked its Compose input. Both were corrected and rerun. The isolated test harness uses the repository's test-only mnemonic opt-in. Live servers keep it disabled.
- Dry-run preserved the source-only test directory. The isolated installation passed check-only with no key changes and no identity mutations. The plain checkout check failed for the missing private state described in section 1.
- Docker CLI was absent. YAML parsing and CI configuration checks passed. No Docker image, external hospital service, live licence service, clinical model deployment, high-availability failover or external security assessment was verified.
- This review covers selected code paths and authorized local checks. It makes no universal defect-free, regulatory, clinical or device compatibility claim.
