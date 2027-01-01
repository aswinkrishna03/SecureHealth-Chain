# SecureHealth Chain portal

The active web application is served by backend/server.py. The separate React client has not been migrated. Use synthetic records only. No clinical release or production security certification is implied.

## Local demonstration

Use a disposable checkout with no production configuration or access to a real database, mail server or ledger. After installing Python 3.11 dependencies from backend/requirements.txt, run these commands in PowerShell from the project root.

```powershell
$env:SHC_ENV = 'development'
$env:SECUREHEALTH_ENV = 'development'
$env:ENABLE_DEMO_SEED = '1'
$env:ALLOW_DEV_MNEMONIC = '1'
$env:MYSQL_HOST = '127.0.0.1'
$env:MYSQL_PORT = '13309'
$env:GANACHE_URL = 'http://127.0.0.1:17545'
python backend/server.py
```

The two dependency ports above should be unused for the in-memory demonstration. Visit http://127.0.0.1:5000 and use the local accounts in README.md. Stop the server with Ctrl+C. Use a separate shell for any other environment. Demo accounts are public fixtures. Never expose this instance to a network. The bundled research model is simulation-only, so scoring and adoption are deliberately unavailable.

## Interface

- Doctors can search current entries by name, record ID, clinician, diagnosis or vitals. Narrow screens display labeled record cards.
- Patient shortcuts open profile, reports and consent. Consent history shows saved decisions with dates.
- Administrators can view dependency checks in Federated learning. Ledger fallback does not prove on-chain verification.
- The moon or sun switches themes. Only the theme preference is persisted by the new presentation code.

The new artwork is a generated illustration of a fictional hospital. Local UI dependencies include Tailwind CSS, Lucide SVGs and html5-qrcode. Their licenses accompany the assets. To regenerate utility styles after adding new Tailwind classes, install the locked frontend dependencies, then run from the root.

```powershell
node frontend/node_modules/tailwindcss/lib/cli.js --content "./backend/static/index.html,./backend/static/workflows.js,./backend/static/portal.js" --minify -o backend/static/utilities.css
```

## Deployment changes

An unset environment selects production safeguards. Do not deploy .env.example unchanged. The guard validates SHC_ENV, SECUREHEALTH_ENV, APP_ENV and FLASK_ENV for consistency. Staging and production require a real HTTPS origin in PUBLIC_BASE_URL, FORCE_HTTPS=1, separate strong KMS_MASTER_KEK and MFA_ENCRYPTION_KEY secrets, MYSQL_PASSWORD and CLAMAV_HOST. Use a managed secret store and the key format required by HospitalKeyManager. Configure real TLS termination on a trusted proxy. Setting a flag alone provides no transport encryption. Demo seeding, deterministic development keys, legacy contract mode, tamper demo and automatic CMO signing must be off.

The server requires a working persistent database at startup and before POST operations in these modes. Persistent session lookups consult the database, and logout reports revocation errors. Configure authenticated SMTP with STARTTLS for password recovery. Reset tokens no longer appear in console output. Browser sessions use HttpOnly cookies. CLI bearer support remains for non-browser clients. Update integrations for POST-only adoption and dismissal, explicit boolean consent choices and admin-only database status.

## Evidence and remaining work

Desktop browser checks covered doctor and patient sign-in, navigation, logout, theme switching, and consent access. The mobile layout was checked at 390 pixels for sign-in, doctor records, search and navigation. Isolated HTTP checks exercised login, session and role restrictions, invalid input, consent history, sign-out, status reporting and simulated-model refusal. The admin account was checked through HTTP. Browser and HTTP checks were separate. Run the offline tests with the commands below.

```powershell
python backend/test_portal_safety.py
python backend/test_checked_screening.py
node --check backend/static/portal.js
node --check backend/static/workflows.js
```

Before any real patient data is used, verify hospital membership and sharing permissions end to end, including attachments and emergency review. Registration checks a directory name but does not prove patient affiliation. Validate durable writes and recovery under real MySQL outages, MFA enrollment and revocation across processes, SMTP, TLS, malware scanning, backups, network separation, and staff access review. Reconcile model selection across hospital and global routes. Review dependency versions and existing HTML rendering, validate accessibility and every clinical workflow, and obtain independent security, privacy and clinical review. The new controls do not constitute a complete security audit.

