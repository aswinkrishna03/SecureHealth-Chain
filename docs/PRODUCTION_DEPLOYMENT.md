# Single-hospital deployment runbook

This is an isolated release candidate for Linux amd64. Exercise each step with synthetic data on a private host before considering a clinical deployment. No hospital approval, compliance certification or availability guarantee is implied. The single portal process and local volumes require planned downtime. Shared-schema migration, multi-host failover and the federation coordinator are outside this stack.

## Prepare a release

1. Check out the reviewed commit on a clean build host. Run the repository tests, `python3 scripts/check_compose.py` and the Linux CI image checks. Record the exact commit, dependency review, image scan and test results. The Docker builds use hashed Linux wheels for Python 3.11. Regenerate the lock from `backend/requirements-prod.txt` with a reviewed toolchain whenever dependencies change.
2. Build for `linux/amd64` and publish the approved portal image to your private registry. Record its registry digest and retain the previous approved digest. Pin MySQL and Nginx upgrades separately and rehearse their rollback. Verify the actual image signatures through your registry policy before use.
3. Use a dedicated, patched, access-controlled host with encrypted local storage and Compose v2. Do not share Docker access. Restrict outbound access to necessary private services. Keep the gateway behind an operator-only network until checks and approvals are complete. Keep host time synchronized.
4. Prepare an authenticated Redis endpoint with a trusted TLS certificate and a dedicated namespace or instance. Provide a reachable ClamAV daemon on a protected private link and an approved HTTPS RPC endpoint with the deployed registry. Verify the chain, address, ABI and deployed code independently. Never use a development chain or signing keys for clinical data.

Set the following nonsecret variables in a protected operator environment outside the checkout. Use a clean shell without inherited demo settings. Run commands from the repository root.

| Setting | Value |
| --- | --- |
| `SHC_SITE_ID`, `SHC_SITE_STORE_ID` | Exact hospital ID and a unique lowercase UUIDv4. Retain both through upgrades and recovery. The UUID namespaces the volumes. |
| `SHC_IMAGE_REPO`, `SHC_IMAGE_SHA256` | Registry repository without a tag, and the approved image digest as 64 lowercase hex characters without a prefix. |
| `SHC_REGISTRY_MANIFEST`, `SHC_MANIFEST_SHA256` | Absolute path to the reviewed deployment JSON and its independently recorded SHA-256 in lowercase hex. |
| `PUBLIC_BASE_URL` | Exact HTTPS browser origin, including a non-default port when applicable. |
| `SHC_BIND_IP`, `SHC_HTTPS_PORT` | Defaults to loopback on port 8443. Bind only to an approved interface after verifying firewall rules. |
| `CLAMAV_HOST`, `CLAMAV_PORT` | Private scanner host and port. Port defaults to 3310. |
| `SHC_SECRET_DIR` | Absolute path to the protected secret directory outside the checkout. |

Materialize the files below from the site's secret manager. Limit read access to the relevant container identities and authorized operators. Check permissions with the actual image UIDs on the target host. The application reads text secrets from regular files on startup. Avoid symlinks, whitespace and shell expansion. Never print, commit or include secrets in support bundles.

- Use independent random values of at least 32 bytes each, hex encoded, for `mysql_root_password`, `mysql_password`, `mfa_encryption_key` and `kms_master_kek`. Protect recoverable copies of the encryption keys separately. Changing the MySQL files alone does not rotate an existing database account.
- Set `redis_url` to an authenticated `rediss` URL without query options. Set `ganache_url` to the approved HTTPS RPC URL without userinfo. Keep both files private.
- Set `tls_chain` and `tls_key` to the PEM certificate chain and matching private key for the gateway. Check hostname, chain and expiry. Plan renewal and a tested gateway reload.
- Only during bootstrap, provide `bootstrap_admin_email` and `bootstrap_admin_password` for the first authorized site administrator. Remove these temporary files from service access immediately after the one-time step.

## Provision a new hospital

Use only fresh, empty stores. Stop if an existing or partially provisioned installation is detected. Never rerun provisioning to fix a failed check. Identify the cause and preserve all volumes.

```sh
set -eu
site() { docker compose --env-file /dev/null -f docker-compose.production.yml "$@"; }
site config --quiet
site pull
site up -d --wait mysql
site run --rm portal provision
site run --rm portal verify
docker compose --env-file /dev/null -f docker-compose.production.yml -f docker-compose.provision.yml run --rm portal bootstrap
```

Withdraw the bootstrap credentials. Provision two additional authorized administrators in separate interactive sessions. Each command grants full local administration. Verify each person's identity and role independently.

```sh
site run --rm portal admin
site run --rm portal admin
site up -d --wait portal gateway
site ps
```

Complete MFA enrollment and the independent submission, review and activation workflow in [site deployment](SITE_DEPLOYMENT.md) through restricted HTTPS access. A new unapproved site must remain unready. Use the same maintenance window and interactive workflow for `pharmacist` and `lab_tech` if required. Stop portal writers first.

## Verify before opening traffic

- Check certificate validation and the effective browser origin through the intended ingress. Confirm the real peer address reaches Nginx. If another proxy terminates TLS, explicitly configure and test its trust boundary, client addressing and rate limits before release.
- Verify the service internally. The gateway denies readiness and metrics paths. The container health check tests process liveness only.

```sh
site exec -T portal python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:5000/api/readiness/site', timeout=20).read().decode())"
```

A passing site check requires accessible accounts, the clinical store and its key, an active hospital, the scanner, rate limiting, a live delivery worker and a matching registry. HTTP 503 blocks release. Federation uses separate coordinator checks at `/api/readiness` and additionally requires reviewed models and TLS assets. Registry connectivity alone does not prove transaction signing or finality.

- Verify login, MFA, role boundaries, refusal of cross-hospital requests, invitation expiry, report scans, chart corrections, queued delivery and confirmed registry receipts with synthetic fixtures. Exercise restart, an unavailable scanner and Redis interruption. Confirm the host can restore an encrypted backup into quarantine. Keep traffic closed on any failure.
- Monitor internal authenticated `/api/metrics`, delivery backlog and age, manual reviews, disk space, HTTP failures, backups, certificate expiry and dependency failures. Configure alert recipients, escalation times and retention locally. Review application, proxy and provider logs for sensitive fields.
- Require independent security, clinical safety and privacy review, an incident owner and signed hospital authorization before using any real records.

## Update or roll back

Drain ingress, stop gateway and portal, and pause all other writers. Follow the [backup and recovery drill](PHASE2_RECOVERY.md) for a consistent encrypted backup, preserving the original bindings, keys, account database and volume set. Verify restoration in quarantine. Keep the previous release configuration and record schema compatibility.

Change only the approved portal digest and run the following with the same site environment and shell function. Verify readiness and repeat the synthetic checks before reopening ingress.

```sh
site pull portal
site run --rm portal verify
site up -d --wait --no-deps portal
site up -d --wait gateway
```

If a release fails, keep traffic closed. For compatible data, stop writers and repeat with the prior verified digest. Incompatible data requires the reviewed recovery procedure and reconciliation of changes since backup. Never discard volumes, replace encryption keys or change store IDs as a rollback shortcut.
