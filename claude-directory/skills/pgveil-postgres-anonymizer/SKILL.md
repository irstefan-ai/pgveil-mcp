---
name: pgveil-postgres-anonymizer
description: Audit PostgreSQL and SQL schemas for GDPR and DORA PII columns and generate deterministic, referentially intact PostgreSQL pgcrypto or PostgreSQL Anonymizer (anon) staging scripts.
---

# PostgreSQL PII Anonymizer & GDPR Staging Snapshots

Use this skill whenever the user needs to sanitize production database dumps for staging or CI, audit SQL migrations (`schema.sql`, Prisma, Drizzle, TypeORM, Knex, Alembic) for GDPR or DORA PII exposure, or generate deterministic data masking rules that preserve `UNIQUE` constraints, foreign keys, Luhn card checksums, and ISO-13616 Mod-97 SEPA IBAN validation.

## 1. Comprehensive PII Discovery

Scan `CREATE TABLE`, `ALTER TABLE`, and ORM models for direct and indirect identifiers:
- **Contact and Identity:** `email`, `phone`, `mobile`, `full_name`, `first_name`, `last_name`, `address`, `street`, `postal_code`, `birth_date`
- **Government and Tax IDs:** `ssn`, `cnp`, `nin`, `passport`, `national_id`, `vat_id`, `tax_id`, `cui`
- **Financial and Regulated:** `iban`, `bic`, `pan`, `card_number`, `account_number`, `salary`
- **Secrets and Session Artifacts (MUST NULL or TRUNCATE):** `password_hash`, `api_key`, `access_token`, `refresh_token`, `totp_secret`, `webhook_secret`, `session_token`
- **Embedded JSONB and Text:** `metadata`, `payload`, `raw_webhook`, `audit_diff`, `notes`, `ip_address`

## 2. Deterministic PostgreSQL `pgcrypto` Anonymization Rules

Always wrap staging anonymization in a transaction with a **production safety guard** first:

```sql
DO $$
BEGIN
  IF current_database() ~* '(prod|production|live|master|primary)' THEN
    RAISE EXCEPTION 'ABORTED: Refusing to run PII anonymization on production database "%"', current_database();
  END IF;
END $$;
```

Use `CREATE EXTENSION IF NOT EXISTS pgcrypto;` and a per-run secret salt stored in a session setting (`pg_temp` helper functions) so:
1. **Unique Emails (`UNIQUE`-safe):** Derive a 16-hex HMAC-SHA256 digest of the normalized lowercase address and append a reserved non-routable `.invalid` test suffix (RFC 2606).
2. **Unique Phones (E.164 `UNIQUE`-safe):** Derive an 8-digit deterministic national number from the HMAC-SHA256 digest prefixed with `+407`.
3. **Payment Cards (Luhn-valid test prefix `400000`):** Compute 9 deterministic middle digits from HMAC plus the exact Luhn check digit as the 16th digit.
4. **SEPA IBANs (ISO-13616 Mod-97 valid):** Compute deterministic account digits from HMAC and calculate `98 - (numeric_representation % 97)` for the 2-digit check code.
5. **Auth Tokens and Webhook Secrets:** Set to `NULL` and `TRUNCATE` active session and password-reset tables so staging workers can never message or bill real customers.
6. **JSONB Payloads:** Strip or overwrite nested `email`, `phone`, `iban`, `ip`, and `name` keys using `jsonb_set` and `-` operators.

## 3. Declarative Role-Based Masking (`PostgreSQL Anonymizer` `anon`)

When dynamic masking for read-only analysts is requested, generate `SECURITY LABEL FOR anon ON COLUMN ... IS 'MASKED WITH FUNCTION ...'` DDL alongside role grants.
