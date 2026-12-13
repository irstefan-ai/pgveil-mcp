# Pgveil — PostgreSQL PII Anonymizer & GDPR Staging Snapshots

Official Claude plugin for Pgveil — audit PostgreSQL, SQL Server, MySQL, and MariaDB schemas for GDPR Article 25 and DORA Articles 28–30 personal data (PII), and generate deterministic, referentially intact staging anonymization SQL scripts (HMAC digests, Luhn-valid test cards, ISO-13616 Mod-97 SEPA IBANs, and role-based masking security labels).

## Included Skill

- **PostgreSQL PII Anonymizer:** Scans `CREATE TABLE`, `ALTER TABLE`, and ORM schema definitions for personal data columns and outputs transaction-wrapped PostgreSQL anonymization SQL with a fail-closed production database guard.
