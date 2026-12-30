# Deployment Guide

## 1. Local Development (Windows PowerShell)
1. **MySQL (XAMPP):** `C:\xampp\mysql\bin\mysqld.exe --defaults-file=C:\xampp\mysql\bin\my.ini --standalone`
2. **Ganache:** `npx ganache --port 7545 --networkId 5777 --wallet.deterministic`
3. **Deploy Contract & Start Server:**
   ```powershell
   python blockchain\scripts\deploy_to_ganache.py
   python backend\server.py
   ```
4. **Browser:** `http://127.0.0.1:5000`

## 2. Multi-Process Local Flower Testing (TLS + ECDSA + CKKS)
```powershell
python fl_core\run_flower_network.py --rounds 2 --epsilon 1.0
```
Or click **Run Flower Network (CKKS + TLS + ECDSA)** inside the Admin **FL Hub**.

## 3. Multi-Container Staging (`docker-compose.yml`)
1. Copy `.env.example` to `.env` and set strong `MYSQL_ROOT_PASSWORD`, `MFA_ENCRYPTION_KEY`, `BACKUP_ENCRYPTION_KEY`, and `DISABLE_DEMO_SEED=1`.
2. Start core services: `docker compose up -d --build`
3. Start hospital Flower nodes: `docker compose --profile fl-nodes up -d --build`
4. Place `deploy/nginx/securehealth.conf` in front of port 5000 with real TLS certs.

## 4. Production Hospital Deployment (Checklist — Not Yet Executed)
- Deploy each hospital node inside the hospital's own VPC/on-prem server with VPN/WireGuard or public TLS.
- Replace Ganache with a governed PoA/consortium blockchain.
- Move CKKS decryption to an external HSM/threshold multi-party service.
- Move CMO signing keys to dedicated hardware tokens/HSMs.
- Enable SQLCipher / full-disk encryption, NTP log sync, and external SIEM monitoring.
- Complete DPDP Act 2023 legal review and independent clinical validation before connecting real patient data.
