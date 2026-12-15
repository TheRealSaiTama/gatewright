# Gatewright

Agentic security auditor for repositories and verified-owned web targets, built around two code-enforced gates:

1. **Ownership Gate** (`src/gatewright/ownership/`): Outbound network auditing (`--mode url`) is blocked unless target control is verified via `_gatewright.<domain>` DNS TXT, `/.well-known/gatewright.txt`, or `<meta name="gatewright-verification">` and bound into an HMAC-SHA256 signed `scope.json`. Private GitHub tokens are checked for read-only scopes.
2. **Evidence Gate** (`src/gatewright/evidence/`): Deterministic scanner findings (`gitleaks`, `semgrep`, `trivy`, `osv-scanner`) and HTTP probes enter a dual-graph task engine (`assets` + `exploration_nodes`/`edges` + `anchors` + `coverage`). A fresh-context `FreshValidator` replays evidence independently before promoting a finding to `confirmed`; unconfirmed and rejected findings move to the report appendix.

## Architecture

- **Dual-graph store** (`src/gatewright/store/`): PostgreSQL (`migrations/postgres/001_init.sql`) and zero-dependency SQLite parity (`migrations/sqlite/001_init.sql`) covering `tasks`, `task_scope`, `goals`, `constraints`, `assets`, `exploration_nodes`, `exploration_edges`, `anchors`, `findings`, `finding_evidence`, `activity`, and `coverage`.
- **Engine & Agent roles** (`src/gatewright/engine/`, `src/gatewright/agents/`): `GoalsAgent`, `PlannerAgent`, `WorkerAgent`, and `ValidatorAgent` loop over uncovered directions, enforce strong/fast model routing (with deterministic offline fallback when no LLM API key is configured), and recover stale intents on crash resume.
- **ToolProxy & Sandbox** (`src/gatewright/proxy/`): Hard-banned offensive/destructive binaries and flags enforced in code, argv-prefix allowlist, stripped env, budget caps, rate governor, per-run nonce untrusted output framing, and `--network=none` Docker sandbox runner.
- **API & Live Console** (`src/gatewright/api/`, `frontend/`): Shared `GatewrightService` with a FastAPI adapter and zero-dependency HTTP/SSE server serving the compiled React/TypeScript **Gatewright Bungalow** glassmorphism/neumorphism console (`Sunroom`, `Blueprint Studio`, `Evidence Vault`, `Gatehouse`, `Watchtower`) with Daylight Limestone and Evening Hearth themes.

## Quickstart

### 1. Install scanner binaries

```bash
python scripts/install-tools.py
```

Or run the hardened non-root container (`gitleaks`, `trivy`, `osv-scanner`, and `semgrep` included):

```bash
docker build -t gatewright:0.1.0 .
docker run --rm -v gatewright-cache:/cache -v "$PWD/gatewright-out:/out" \
  gatewright:0.1.0 audit https://github.com/juice-shop/juice-shop --out /out
```

### 2. Audit a repository (Mode A)

```bash
PYTHONPATH=src python -m gatewright audit https://github.com/juice-shop/juice-shop --out gatewright-out
```

Outputs `findings.json`, `audit.json`, `gatewright.sarif` (SARIF 2.1.0), `report.html`, `graph.json`, and `gatewright.db`.

Optional LLM enrichment via environment variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `GEMINI_API_KEY`). Without keys, Gatewright runs its deterministic static triage, reachability trace, and replay validator offline.

### 3. Audit a verified URL (Mode B)

```bash
PYTHONPATH=src python -m gatewright scope challenge https://example.com
PYTHONPATH=src python -m gatewright scope verify https://example.com --method well_known --token <TOKEN> --out scope.json
PYTHONPATH=src python -m gatewright audit https://example.com --mode url --scope scope.json --out gatewright-out
```

### 4. Launch API & live console

```bash
PYTHONPATH=src python -m gatewright serve --host 127.0.0.1 --port 8080
```

Or run with PostgreSQL via `docker compose up --build`.

## Verification

```bash
python -m unittest discover -s tests -v
python scripts/selftest.py
python scripts/check-output.py gatewright-out
```
