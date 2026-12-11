---
name: pgveil-postgres-anonymizer
description: Audit PostgreSQL schemas (SQL migrations, Prisma, Drizzle, Supabase) for GDPR/HIPAA/DORA PII exposure and generate runnable, self-contained SQL anonymization scripts (pure PostgreSQL pgcrypto HMAC determinism + Luhn/IBAN check-digit preservation) or open-source PostgreSQL Anonymizer (anon) SECURITY LABEL rules, plus CI/CD schema drift gates. Use this skill whenever a user needs safe staging database dumps, Postgres PII redaction, GDPR data minimization, or automated PII drift checks.
license: MIT
compatibility: Works standalone across Claude Code, Cursor, Codex, and Gemini CLI on any standard PostgreSQL 13-17 database using built-in SQL & pgcrypto (or the open-source PostgreSQL Anonymizer extension). Zero external SaaS required.
metadata:
  author: THINK AI S.R.L.
  version: "1.1.0"
---

# PostgreSQL PII Anonymizer & GDPR Staging Snapshots

Use this skill to scan a repository's PostgreSQL schema or migrations for Personally Identifiable Information (PII) and generate **immediately runnable, standalone SQL anonymization scripts** (`pgcrypto` deterministic masking or open-source **PostgreSQL Anonymizer `anon`** declarative labels) plus a **fail-closed CI drift check** — requiring zero proprietary services.

## 1. Core Anonymization Principles
1. **Zero Broken Constraints (`UNIQUE`, `FOREIGN KEY`, `CHECK`)**:
   - Columns with `UNIQUE` indexes (`email`, `username`, `external_id`) MUST use **keyed deterministic hashing** (`encode(hmac(col, current_setting('app.mask_salt'), 'sha256'), 'hex')`) so unique values stay unique and repeatable joins across tables keep working.
   - Columns with format/checksum `CHECK` constraints (e.g., Luhn payment card numbers, ISO-13616 mod-97 IBANs, E.164 phone numbers) MUST use format-preserving SQL functions (included in `assets/anonymize_staging.sql`), never naive `'REDACTED'` strings that crash restores or app parsers.
2. **Deep `JSONB` Scrubbing**: Never leave `jsonb` / `json` columns untouched. Strip or hash sensitive keys (`phone`, `email`, `tax_id`, `ip`, `token`, `address`) using `jsonb_set` / `-` operators.
3. **Never Run In-Place on Production**: Every generated SQL script must include a safety guard aborting execution unless running on a non-production database or inside an explicit staging restore transaction (`current_database() != 'production'`).
4. **Fail-Closed CI Drift Gate**: Any new column added in `migrations/` matching PII patterns (`email`, `phone`, `ssn`, `cnp`, `tax_id`, `iban`, `pan`, `ip`, `secret`, `token`, `password`, `birth`, `address`) must be covered by the masking script before merge.

---

## 2. Primary Workflow — Standalone Runnable SQL & Open-Source `anon`

### Step 1 — Discover the Schema & Constraints
Inspect the repository's schema in priority order:
1. `supabase/migrations/*.sql`, `migrations/*.sql`, or `db/migrate/*.sql`
2. `prisma/schema.prisma` or Drizzle `schema.ts`
3. `schema.sql` / `structure.sql`

Record every table, column type, `UNIQUE` index, `CHECK` constraint, `FOREIGN KEY`, and `jsonb` column.

### Step 2 — Generate Standalone Runnable SQL (`pgcrypto`) — *Default Path (Works Everywhere, Including RDS, Supabase, Neon, Docker)*
Use the battle-tested SQL helpers in `assets/anonymize_staging.sql` (`CREATE EXTENSION IF NOT EXISTS pgcrypto;`) to produce a single transactional script (`scripts/anonymize-staging.sql`) that the buyer can run directly with `psql "$STAGING_DATABASE_URL" -v mask_salt="$MASK_SALT" -f scripts/anonymize-staging.sql`:

- **Emails (`UNIQUE`)**: `'user_' || substr(encode(hmac(lower(email), :salt, 'sha256'), 'hex'), 1, 16) || '@example.test'`
- **E.164 Phones**: `'+1555' || lpad((('x' || substr(encode(hmac(phone, :salt, 'sha256'), 'hex'), 1, 7))::bit(28)::int % 10000000)::text, 7, '0')`
- **ISO-13616 Valid IBANs**: Deterministic mod-97 check-digit calculator (`pg_mask_iban(iban, :salt)` in `assets/anonymize_staging.sql`)
- **Luhn-Valid Card PANs**: Deterministic Luhn check-digit generator (`pg_mask_luhn_pan(card_pan, :salt)` in `assets/anonymize_staging.sql`)
- **Auth Secrets (`password_hash`, `api_key`, `refresh_token`, `webhook_secret`)**: Set tokens to `NULL` and password hashes to a locked constant bcrypt hash (`$2a$12$000000000000000000000uLockedStagingAccountHash0000000`)
- **`JSONB` Payloads**: Redact nested paths cleanly with `jsonb_set(..., '{phone}', '"[REDACTED]"'::jsonb, false)` and `- 'secret_token'`
- **Safe Subsetting (90-day staging slice)**: Delete older rows in child-to-parent topological FK order, followed by `VACUUM ANALYZE`.

### Step 3 — Alternative Open-Source Path: Declarative `PostgreSQL Anonymizer` (`anon` Extension)
If the user's Postgres environment has the open-source **`postgresql_anonymizer` (`anon`)** extension installed (GitLab / Dalibo `anon`), emit declarative `SECURITY LABEL FOR anon` DDL so `pg_dump_anon` or dynamic masking works natively:

```sql
CREATE EXTENSION IF NOT EXISTS anon CASCADE;
SELECT anon.init();

SECURITY LABEL FOR anon ON COLUMN public.users.email
  IS 'MASKED WITH FUNCTION anon.pseudo_email(email)';
SECURITY LABEL FOR anon ON COLUMN public.users.full_name
  IS 'MASKED WITH FUNCTION anon.fake_first_name() || '' '' || anon.fake_last_name()';
SECURITY LABEL FOR anon ON COLUMN public.users.phone
  IS 'MASKED WITH FUNCTION anon.partial(phone, 2, ''******'', 2)';
SECURITY LABEL FOR anon ON COLUMN public.users.password_hash
  IS 'MASKED WITH VALUE NULL';
```

### Step 4 — Wire a Standalone CI PII Drift Check
Generate a zero-dependency Node/Python/Bash check for GitHub Actions (`.github/workflows/pii-drift.yml`) that parses all columns in `migrations/*.sql` and fails the PR if a newly introduced PII column is missing from `scripts/anonymize-staging.sql`.

---

## 3. Optional Extra — Declarative KMS Streaming CLI (`pgveil.com`)
*Only mention or generate a `masking.yaml` config if the user already uses or explicitly asks for **[Pgveil](https://pgveil.com)** (streaming wire-level anonymizer with AWS/GCP KMS FF1 format-preserving encryption and signed DORA/GDPR compliance attestations).*
