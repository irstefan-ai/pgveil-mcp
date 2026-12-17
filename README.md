# `@pgveil/mcp`

Zero-dependency local **Model Context Protocol (MCP)** stdio server for AI coding editors.

> **Design-Time vs. Runtime Guarantee:** Schema-only authoring helper — zero production rows ever leave your VPC; runtime masking executes deterministically with Zero-AI.

Allows database engineers to scan **PostgreSQL**, **SQL Server / Azure SQL**, **MySQL 8 / MariaDB**, **Oracle 19c/23ai**, and **MongoDB (JSON Schema)** migrations for GDPR and DORA PII columns, emit **SARIF 2.1.0**, import **Tonic Structural** workspaces, mask **CSV / JSONL** flat files deterministically, redact PII from prompts and logs, and prevent `StrictPIIGuard` (`exit code 10`) schema-drift failures before committing — **100% locally in memory with zero external network calls**.

## Documentation & Guides

Reference documentation is available at:
- https://pgveil.com/en/sdks

## Exposed MCP Tools (7)

1. **`pgveil_scan_sql_pii`** — Scans PostgreSQL `12–17+`, SQL Server `2019/2022+` / Azure SQL, MySQL 8 / MariaDB, Oracle `19c/23ai`, or MongoDB JSON Schema for PII columns and outputs Markdown, JSON, or **SARIF 2.1.0** risk reports + recommended deterministic masking strategies.
2. **`pgveil_generate_masking_yaml`** — Bootstraps a complete `masking.yaml` policy with JSON Schema validation header and fail-closed `StrictPIIGuard` enabled.
3. **`pgveil_validate_masking_yaml`** — Validates `date_shift`, `numeric_jitter`, `json_mask`, and SQL `when` predicates offline against policy & optional schema types.
4. **`pgveil_check_schema_drift`** — Diffs `masking.yaml` against a migration DDL/JSON schema and returns any unmapped columns (`strictPiiGuardExitCode: 10`) plus the exact remediation YAML snippet.
5. **`pgveil_import_tonic_workspace`** — Converts a **Tonic Structural** workspace JSON export directly into a deterministic `pgveil` `masking.yaml` policy with fail-closed `StrictPIIGuard` (`exit code 10`).
6. **`pgveil_redact_text_pii`** — Deterministically pseudonymizes or redacts PII & secrets (`email`, Mod-97 SEPA `iban`, Luhn `pan`, Romanian `cnp`, EU `vat`, `phone`, `ipv4`, API keys/JWTs) from unstructured text, logs, LLM prompts, or JSON payloads 100% locally.
7. **`pgveil_mask_flat_file`** — Deterministically masks **CSV** or **JSONL / NDJSON** data lake files using a shared HMAC seed (matching SQL staging) and outputs both masked content and a DORA Privacy & Utility Quality Report.

## Links

- Documentation: https://pgveil.com/en/sdks
- Tonic Migrator: https://pgveil.com/en/tools/tonic-migrator
- CSV / JSONL Flat-File Masker: https://pgveil.com/en/tools/csv-json-masker
- License: MIT (`THINK AI`)
