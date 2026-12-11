# `@pgveil/mcp`

Zero-dependency local **Model Context Protocol (MCP)** stdio server for **Cursor**, **Claude Code**, **Google Antigravity**, **Windsurf**, and **GitHub Copilot**.

Allows AI coding agents to automatically scan **PostgreSQL**, **SQL Server / Azure SQL**, **MySQL 8 / MariaDB**, **Oracle 19c/23ai**, and **MongoDB (`$jsonSchema`)** migrations for GDPR / DORA PII columns, emit **SARIF 2.1.0**, import **Tonic.ai Structural** workspaces, mask **CSV / JSONL** flat files deterministically, redact PII from prompts/logs, and prevent `StrictPIIGuard` (`exit code 10`) schema-drift failures before committing — **100% locally in memory with zero external network calls**.

## Install as AI Agent Plugin (Gemini / Claude / OpenAI Codex / Cursor)

- **Google Gemini CLI (Official Extensions Gallery):**
  ```bash
  gemini extensions install https://github.com/irstefan-ai/pgveil-mcp
  ```
- **Anthropic Claude Code:**
  ```bash
  /plugin marketplace add irstefan-ai/pgveil-mcp
  ```
- **OpenAI Codex CLI:**
  ```bash
  codex plugin marketplace add irstefan-ai/pgveil-mcp
  ```
- **Universal Agent Skills (`skills.sh` / Cursor / Windsurf / Antigravity):**
  ```bash
  npx skills add irstefan-ai/pgveil-mcp
  ```

## Configure Directly in `mcp.json`

```json
{
  "mcpServers": {
    "pgveil": {
      "command": "npx",
      "args": ["-y", "@pgveil/mcp"]
    }
  }
}
```

## Exposed MCP Tools (7)

1. **`pgveil_scan_sql_pii`** — Scans PostgreSQL `12–17+`, SQL Server `2019/2022+` / Azure SQL, MySQL 8 / MariaDB, Oracle `19c/23ai`, or MongoDB `$jsonSchema` for PII columns and outputs Markdown, JSON, or **SARIF 2.1.0** risk reports + recommended deterministic masking strategies.
2. **`pgveil_generate_masking_yaml`** — Bootstraps a complete `masking.yaml` policy with `# yaml-language-server: $schema=https://pgveil.com/schemas/masking.schema.json` and fail-closed `StrictPIIGuard` enabled.
3. **`pgveil_validate_masking_yaml`** — Validates `date_shift`, `numeric_jitter`, `json_mask`, and SQL `when` predicates offline against policy & optional schema types.
4. **`pgveil_check_schema_drift`** — Diffs `masking.yaml` against a migration DDL/JSON schema and returns any unmapped columns (`strictPiiGuardExitCode: 10`) plus the exact remediation YAML snippet.
5. **`pgveil_import_tonic_workspace`** — Converts a **Tonic.ai Structural** workspace JSON export directly into a deterministic `pgveil` `masking.yaml` policy with fail-closed `StrictPIIGuard` (`exit code 10`).
6. **`pgveil_redact_text_pii`** — Deterministically pseudonymizes or redacts PII & secrets (`email`, Mod-97 SEPA `iban`, Luhn `pan`, Romanian `cnp`, EU `vat`, `phone`, `ipv4`, API keys/JWTs) from unstructured text, logs, LLM prompts, or JSON payloads 100% locally.
7. **`pgveil_mask_flat_file`** — Deterministically masks **CSV** or **JSONL / NDJSON** data lake files using a shared HMAC seed (matching SQL staging) and outputs both masked content and a DORA Privacy & Utility Quality Report.

## Documentation

- SDKs, CLI & MCP Hub: https://pgveil.com/en/sdks
- Tonic.ai → `masking.yaml` Migrator: https://pgveil.com/en/tools/tonic-migrator
- CSV / JSONL Flat-File Masker: https://pgveil.com/en/tools/csv-json-masker
- License: MIT (`THINK AI`)
