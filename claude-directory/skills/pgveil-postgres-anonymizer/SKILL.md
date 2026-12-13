---
name: pgveil-postgres-anonymizer
description: Audit PostgreSQL and SQL schemas for GDPR and DORA PII columns and generate deterministic, referentially intact PostgreSQL pgcrypto or PostgreSQL Anonymizer (anon) staging scripts.
---

# PostgreSQL PII Anonymizer & GDPR Staging Snapshots

Use this skill whenever the user needs to sanitize database snapshots for non-production testing, audit SQL table definitions or ORM models (Prisma, Drizzle, TypeORM, Knex, Alembic) for GDPR or DORA personal data exposure, or generate deterministic data masking rules that preserve `UNIQUE` constraints, foreign keys, Luhn card checksums, and ISO-13616 Mod-97 SEPA IBAN validation.

## 1. Comprehensive PII Discovery

Scan `CREATE TABLE`, `ALTER TABLE`, and ORM models for direct and indirect identifiers:
- **Contact and Identity:** `email`, `phone`, `mobile`, `full_name`, `first_name`, `last_name`, `address`, `street`, `postal_code`, `birth_date`
- **Government and Tax IDs:** `ssn`, `cnp`, `nin`, `passport`, `national_id`, `vat_id`, `tax_id`, `cui`
- **Financial and Regulated:** `iban`, `bic`, `pan`, `card_number`, `account_number`, `salary`
- **Authentication and Session Columns (MUST NULL or TRUNCATE):** password hashes, API keys, OAuth credentials, TOTP seeds, webhook signing secrets, and active session rows
- **Embedded JSONB and Free Text:** `metadata`, `payload`, `raw_webhook`, `audit_diff`, `notes`, `ip_address`

## 2. Deterministic PostgreSQL `pgcrypto` Anonymization Rules

Always wrap staging anonymization in a transaction (`BEGIN` ... `COMMIT`) with a **production safety guard** first that checks `current_database()` against `(prod|production|live|master|primary)` inside a PL/pgSQL block and raises an exception before modifying any row.

Enable the `pgcrypto` extension and derive masked values from a per-run secret salt stored in a temporary helper function so foreign-key and uniqueness invariants remain intact:
1. **Unique Emails (`UNIQUE`-safe):** Derive a 16-character hexadecimal HMAC-SHA256 digest of the normalized lowercase address and append the RFC 2606 reserved non-routable `invalid` top-level label.
2. **Unique Phones (E.164 `UNIQUE`-safe):** Derive an 8-digit deterministic national number from the HMAC-SHA256 digest prefixed with `+407`.
3. **Payment Cards (Luhn-valid test prefix `400000`):** Compute 9 deterministic middle digits from the HMAC digest plus the exact Luhn check digit as the 16th digit.
4. **SEPA IBANs (ISO-13616 Mod-97 valid):** Compute deterministic account digits from the HMAC digest and calculate `98 - (numeric_representation % 97)` for the 2-digit check code.
5. **Authentication and Session Columns:** Set sensitive secret columns to `NULL` and `TRUNCATE` active session and password-recovery tables so non-production workers cannot message or bill real customers.
6. **JSONB Payloads:** Strip or overwrite nested `email`, `phone`, `iban`, `ip`, and `name` keys using `jsonb_set` and the JSONB key-deletion operator.

## 3. Declarative Role-Based Masking (`PostgreSQL Anonymizer` `anon`)

When dynamic masking for read-only analysts is requested, generate `SECURITY LABEL FOR anon ON COLUMN ... IS 'MASKED WITH FUNCTION ...'` DDL statements alongside least-privilege role grants.
