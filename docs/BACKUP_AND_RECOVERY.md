# Backup and Recovery

## Automated Encrypted Hospital DB Backups (`backend/services/backup_service.py`)
- Uses SQLite's online `.backup()` API (safe during active WAL writes).
- Encrypts snapshots with **AES-256-GCM** (`SHBAK1` magic + 12-byte nonce + 16-byte GCM tag + ciphertext).
- Requires `BACKUP_ENCRYPTION_KEY` (minimum 16 chars; **no hardcoded production default**).
- Triggered via Admin API `POST /api/backup/hospital` (`{"hospital_id": "HOSP-METRO-01"}`), writing to gitignored `backend/data/backups/<hospital_id>_<timestamp>.shbak`.

## Restore Procedure
```python
from backend.services.backup_service import restore_encrypted_backup
restore_encrypted_backup(
    "backend/data/backups/HOSP-METRO-01_20261230T153000Z.shbak",
    "backend/data/hospitals/HOSP-METRO-01.restored.db",
)
```
- Wrong keys or single-bit corruption fail GCM authentication (`ValueError`) before writing any file.
- Verify SQLite integrity (`PRAGMA integrity_check;`) and EHR hashes against Ethereum before swapping a restored DB into service.

## Disaster Recovery Targets (Not Yet Benchmark-Tested in Production)
- Store encrypted `.shbak` backups off-site in separate immutable object storage.
- Maintain separate offline backups of `BACKUP_ENCRYPTION_KEY`, `MFA_ENCRYPTION_KEY`, and CA/blockchain keys.
- Run quarterly restore drills and document actual RTO/RPO.
