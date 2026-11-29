# Backup & Recovery Guide

This guide documents PostgreSQL backup, checksum verification, restore procedures, encryption key custody, and disaster recovery operations.

---

## 1. PostgreSQL Backup Scripts (`scripts/`)

### Create a Verified Backup
`scripts/backup_postgres.sh` produces a `pg_dump` custom-format (`-Fc`) compressed archive with a companion `.sha256` digest:
```bash
PG_HOST=localhost PG_PORT=5432 PG_USER=cloudsentinel PG_DB=cloudsentinel \
  BACKUP_DIR=./backups bash scripts/backup_postgres.sh
```
Output files:
- `./backups/cloudsentinel-<YYYYMMDDTHHMMSSZ>.dump`
- `./backups/cloudsentinel-<YYYYMMDDTHHMMSSZ>.dump.sha256`

### Verify Backup Integrity
`scripts/verify_backup.sh` validates the SHA-256 digest and verifies the `pg_restore` archive table of contents without modifying any database:
```bash
bash scripts/verify_backup.sh ./backups/cloudsentinel-<timestamp>.dump
```

### Restore From Backup
`scripts/restore_postgres.sh` verifies the checksum (when `.sha256` is present) and restores cleanly into the target database (`--clean --if-exists`):
```bash
PG_HOST=localhost PG_PORT=5432 PG_USER=cloudsentinel PG_DB=cloudsentinel \
  bash scripts/restore_postgres.sh ./backups/cloudsentinel-<timestamp>.dump
```

---

## 2. Master Encryption Key Custody

Database backups alone **cannot** decrypt `cloud_credentials`, notification webhook secrets, threat feed headers, AI API keys, or MFA TOTP secrets.
- Store `CREDENTIAL_ENCRYPTION_KEY` (and `PREVIOUS_CREDENTIAL_ENCRYPTION_KEY` during key rotation) in a separate KMS or hardware-backed secret vault (AWS Secrets Manager / KMS, Azure Key Vault, GCP Secret Manager).
- Test key recovery alongside database restore drills before going to production.

---

## 3. Object Storage & Disaster Recovery Checklist

1. **Object Storage Replication**: Enable Cross-Region Replication (S3) or MinIO bucket replication for generated PDF/CSV reports (`reports/<org_id>/<report_id>.<fmt>`).
2. **RPO / RTO Targets**: Schedule automated `pg_dump` or managed WAL continuous archiving to meet organizational RPO (e.g. <= 15 minutes with WAL archiving, <= 24 hours with daily dumps).
3. **Regular Recovery Drills**: Periodically restore the latest `.dump` into an isolated staging database, run `alembic current`, confirm `CREDENTIAL_ENCRYPTION_KEY` decrypts test cloud accounts, and verify `/ready` returns HTTP `200`.
