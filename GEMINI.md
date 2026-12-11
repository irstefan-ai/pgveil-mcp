# Pgveil — Local SQL PII Scanner, GDPR/DORA Anonymizer & Prompt Redactor

You have access to the **@pgveil/mcp** local MCP server (running 100% offline in memory with zero external network calls and zero API keys required) and the standalone PostgreSQL `pgcrypto` / `anon` anonymization workflow in `skills/pgveil-postgres-anonymizer/SKILL.md`.

## Available Local MCP Tools (`pgveil`)
1. `pgveil_scan_sql_pii` — Scan PostgreSQL, SQL Server, MySQL/MariaDB, Oracle, or MongoDB `$jsonSchema` migrations for PII columns and emit Markdown, JSON, or SARIF 2.1.0 reports.
2. `pgveil_generate_masking_yaml` — Generate a deterministic `masking.yaml` policy with fail-closed `StrictPIIGuard`.
3. `pgveil_validate_masking_yaml` — Validate masking rules (`date_shift`, `numeric_jitter`, `json_mask`, SQL `when` predicates) offline.
4. `pgveil_check_schema_drift` — Detect unmapped PII columns introduced by new SQL migrations (`strictPiiGuardExitCode: 10`).
5. `pgveil_import_tonic_workspace` — Migrate Tonic.ai Structural workspace JSON exports to `masking.yaml`.
6. `pgveil_redact_text_pii` — Deterministically redact or pseudonymize emails, Mod-97 SEPA IBANs, Luhn PANs, CNPs, VAT IDs, phones, IPs, and secrets from logs/prompts locally.
7. `pgveil_mask_flat_file` — Deterministically mask CSV or JSONL/NDJSON files using a shared HMAC seed.

For generating direct runnable PostgreSQL `pgcrypto` staging anonymization scripts (unique HMAC emails, E.164 phones, Luhn cards, Mod-97 IBANs, and production safety guards), follow `skills/pgveil-postgres-anonymizer/SKILL.md`.
