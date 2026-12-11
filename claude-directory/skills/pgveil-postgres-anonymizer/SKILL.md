---
name: pgveil-postgres-anonymizer
description: Audit PostgreSQL and SQL schemas for GDPR/DORA PII columns and generate deterministic, referentially intact PostgreSQL pgcrypto or PostgreSQL Anonymizer (anon) staging scripts.
---

# PostgreSQL PII Anonymizer & GDPR Staging Snapshots

Use this skill whenever the user needs to sanitize production database dumps for staging/CI, audit SQL migrations (`schema.sql`, Prisma, Drizzle, TypeORM, Knex, Alembic) for GDPR / DORA PII exposure, or generate deterministic data masking rules that preserve `UNIQUE` constraints, foreign keys, Luhn card checksums, and ISO-13616 Mod-97 SEPA IBAN validation.

## 1. Comprehensive PII Discovery

Scan `CREATE TABLE`, `ALTER TABLE`, and ORM models for direct and indirect identifiers:
- **Contact & Identity:** `email`, `phone`, `mobile`, `full_name`, `first_name`, `last_name`, `address`, `street`, `postal_code`, `birth_date`
- **Government & Tax IDs:** `ssn`, `cnp`, `nin`, `passport`, `national_id`, `vat_id`, `tax_id`, `cui`
- **Financial & Regulated:** `iban`, `bic`, `pan`, `card_number`, `account_number`, `salary`
- **Secrets & Session Artifacts (MUST NULL/TRUNCATE):** `password_hash`, `api_key`, `access_token`, `refresh_token`, `totp_secret`, `webhook_secret`, `session_token`
- **Embedded JSONB / Text:** `metadata`, `payload`, `raw_webhook`, `audit_diff`, `notes`, `ip_address`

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
1. **Emails (`UNIQUE`-safe):** `'user_' || substr(encode(hmac(lower(trim(email)), salt, 'sha256'), 'hex'), 1, 16) || '@staging.invalid'`
2. **Phones (E.164 `UNIQUE`-safe):** `'+407' || lpad((abs(('x' || substr(encode(hmac(phone, salt, 'sha256'), 'hex'), 1, 8))::bit(32)::int) % 100000000)::text, 8, '0')`
3. **Cards (Luhn-valid test prefix `400000`):** Compute deterministic 9 middle digits from HMAC + exact Luhn check digit as the 16th digit.
4. **SEPA IBANs (ISO-13616 Mod-97 valid):** Compute deterministic account digits from HMAC and calculate `98 - (numeric_representation % 97)` for the 2-digit check code.
5. **Auth Tokens & Webhook Secrets:** Set to `NULL` and `TRUNCATE` active session/reset tables so staging workers can never message or bill real customers.
6. **JSONB Payloads:** Strip or overwrite nested `email`, `phone`, `iban`, `ip`, and `name` keys using `jsonb_set` / `-` operators.

## 3. Declarative Role-Based Masking (`PostgreSQL Anonymizer` `anon`)

When dynamic masking for read-only analysts is requested, generate `SECURITY LABEL FOR anon ON COLUMN ... IS 'MASKED WITH FUNCTION ...'` DDL alongside role grants.
