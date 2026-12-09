# `@pgveil/mcp`

Zero-dependency local **Model Context Protocol (MCP)** stdio server for **Cursor**, **Claude Code**, **Google Antigravity**, **Windsurf**, and **GitHub Copilot**.

Allows AI coding agents to automatically scan new PostgreSQL & SQL Server migrations for GDPR / DORA PII columns, generate or update `masking.yaml`, validate StrictPIIGuard rules, and prevent `exit code 10` schema-drift failures before committing — **100% locally in memory with zero external network calls**.

## Configure in Cursor / Claude Code / Antigravity (`mcp.json`)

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

## Exposed MCP Tools

1. **`pgveil_scan_sql_pii`** — Scans PostgreSQL `12–17+` or SQL Server `2019/2022+` / Azure SQL `CREATE TABLE` DDL for PII columns and outputs risk scores + recommended deterministic masking strategies.
2. **`pgveil_generate_masking_yaml`** — Bootstraps a complete `masking.yaml` policy with `# yaml-language-server: $schema=https://pgveil.com/schemas/masking.schema.json`.
3. **`pgveil_validate_masking_yaml`** — Validates `date_shift`, `numeric_jitter`, `json_mask`, and SQL `when` predicates offline.
4. **`pgveil_check_schema_drift`** — Diffs `masking.yaml` against a migration DDL/JSON schema and returns any unmapped columns (`strictPiiGuardExitCode: 10`) plus the exact remediation YAML snippet.

## Documentation

- SDKs, CLI & MCP Hub: https://pgveil.com/en/sdks
- License: MIT (`THINK AI S.R.L.`)
