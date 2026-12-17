# Pgveil — PostgreSQL PII Anonymizer & GDPR Staging Snapshots

Official integration for [Pgveil](https://pgveil.com) — audit PostgreSQL, SQL Server, MySQL, and MariaDB schemas for GDPR Article 25 and DORA Articles 28–30 personal data (PII), and generate deterministic, referentially intact staging anonymization SQL scripts with HMAC digests, Luhn-valid test cards, ISO-13616 Mod-97 SEPA IBANs, and role-based masking security labels.

## Data & Privacy

**Schema-only authoring helper — zero production rows ever leave your VPC; runtime masking executes deterministically with Zero-AI.**

This integration provides a pure local workflow skill with no remote server calls and transmits no database rows, credentials, or schema definitions to any third-party service. Every generated anonymization script includes a fail-closed production database name guard before modifying any table.

## Included Skill

- **pgveil-postgres-anonymizer** — Scans `CREATE TABLE`, `ALTER TABLE`, and ORM schema definitions (Prisma, Drizzle, TypeORM, Knex, Alembic) for direct identifiers, tax IDs, payment fields, authentication columns, and JSONB payloads, then generates transaction-wrapped `pgcrypto` or `PostgreSQL Anonymizer` (`anon`) staging SQL scripts that preserve `UNIQUE` and foreign-key constraints.

## Links

- [Documentation](https://pgveil.com/en/sdks)
- [Privacy Policy](https://pgveil.com/en/privacy)
- License: MIT
