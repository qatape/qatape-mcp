# QATape MCP Server (`qatape-mcp`)

[![CI](https://github.com/qatape/qatape-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/qatape/qatape-mcp/actions/workflows/ci.yml)
[![Glama MCP Server](https://glama.ai/mcp/servers/qatape/qatape-mcp/badges/score.svg)](https://glama.ai/mcp/servers/qatape/qatape-mcp)
[![QATape Pre-Launch](https://qatape.com/api/badge.svg?host=qatape.com&mode=verified)](https://qatape.com/tools)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](LICENSE)

Zero-dependency **Model Context Protocol (MCP)** server for **Claude Code, Cursor, Windsurf, Cline, Zed, and VS Code**. Run pre-launch security & leaked-key scans, offline Supabase Row-Level Security (RLS) SQL audits, Apple App Store rejection risk checks, and dynamic release badges straight from your AI coding assistant — no API key required.

Built by **[QATape](https://qatape.com)** — human-verified desktop & mobile video QA proof delivered in under 24 hours.

## Tools Included

| Tool | Runs | What It Does |
| :--- | :---: | :--- |
| `scan_prelaunch_url` | Live URL (`qatape.com/api/scan`) | Scans HTML & same-origin JS bundles for exposed Stripe/Supabase/OpenAI/AWS keys, HSTS/CSP/clickjacking headers, Supabase exposure, localhost/sourcemap leaks, mobile `390×844` viewport, indexability, and SEO/OG tags. |
| `audit_supabase_rls_sql` | **100% Offline** | Inspects Postgres / Supabase SQL migrations locally for tables missing `ENABLE ROW LEVEL SECURITY`, permissive `USING (true)` write policies, `anon` write grants, `SECURITY DEFINER` functions missing `search_path`, and hardcoded `service_role` keys. |
| `check_app_store_rejection_risk` | **100% Offline** | Scores iOS submission risk against Apple App Store Review Guidelines `2.1`, `3.1.1`, `4.2`, and `5.1.1(v)` with concrete fixes. |
| `generate_prelaunch_badge` | **100% Offline** | Generates dynamic `qatape.com/api/badge.svg` Markdown and HTML badges for READMEs and pull requests. |

## Quick Install

Requires Node.js `>= 20`. No API key or account required.

### Claude Code

```bash
claude mcp add qatape -- npx -y github:qatape/qatape-mcp
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "qatape": {
      "command": "npx",
      "args": ["-y", "github:qatape/qatape-mcp"]
    }
  }
}
```

### Claude Desktop / Windsurf / VS Code

```json
{
  "mcpServers": {
    "qatape": {
      "command": "npx",
      "args": ["-y", "github:qatape/qatape-mcp"]
    }
  }
}
```

### Docker

```bash
docker build -t qatape-mcp .
docker run -i --rm qatape-mcp
```

## Example Prompts Inside Cursor or Claude Code

- *"Run `scan_prelaunch_url` on `https://staging.myapp.com` and fix any missing security headers or leaked keys."*
- *"Audit `supabase/migrations/001_init.sql` with `audit_supabase_rls_sql` and patch every critical RLS issue."*
- *"Check our iOS app submission with `check_app_store_rejection_risk` — we have signup, no in-app delete yet, and Stripe checkout."*
- *"Generate a QATape score badge for `myapp.com` with score `94`."*

## Try Online on Glama

Inspect `qatape-mcp` on the [Glama MCP Server Directory](https://glama.ai/mcp/servers/qatape/qatape-mcp):

- Browse all 4 tools and check the automated server quality score
- Test the server online before installing using [MCP Inspector](https://glama.ai/mcp/inspector)

## Free Browser Tools & Human-Verified Release QA

- **GitHub Action CI Gate:** [github.com/qatape/pre-launch-check](https://github.com/qatape/pre-launch-check) (`uses: qatape/pre-launch-check@v1`)
- **Pre-Launch URL Scanner:** [qatape.com/tools/pre-launch-scanner](https://qatape.com/tools/pre-launch-scanner)
- **Supabase RLS Auditor:** [qatape.com/tools/supabase-rls-auditor](https://qatape.com/tools/supabase-rls-auditor)
- **App Store Rejection Checker:** [qatape.com/tools/app-store-rejection-checker](https://qatape.com/tools/app-store-rejection-checker)
- **Need real-browser video release proof & 2-account auth/RLS verification before launch?** [qatape.com](https://qatape.com) delivers human-verified HD video QA proof in <24 hours (0% false positives).

## License

MIT © [QATape](https://qatape.com)
