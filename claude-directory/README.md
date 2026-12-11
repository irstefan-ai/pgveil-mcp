# Pgveil — PostgreSQL PII Anonymizer & GDPR Staging Snapshots

Official Claude plugin for **[Pgveil](https://pgveil.com)** — audit PostgreSQL, SQL Server, MySQL, and MariaDB schemas for GDPR Art. 25 and DORA Art. 28–30 personal data (PII), and generate deterministic, referentially intact staging anonymization SQL scripts (`pgcrypto` HMAC, Luhn-valid cards, ISO-13616 Mod-97 IBANs, and `PostgreSQL Anonymizer` `anon` security labels).

## Included Skill
- **PostgreSQL PII Anonymizer (`pgveil-postgres-anonymizer`):** Scans `CREATE TABLE`, `ALTER TABLE`, and ORM schema definitions for PII columns and outputs runnable, transaction-wrapped PostgreSQL anonymization SQL with a fail-closed production database guard.

## Links
- Documentation: https://pgveil.com/en/sdks
- Privacy Policy: https://pgveil.com/en/privacy
- License: MIT
