# Gatewright Progress & Status

Completed inventory and Phases 0–6 implementation against `ANTIGRAVITY_PROMPT.md` on 2026-12-15.

## Phase status

| Phase | Deliverable | Status | Notes |
|---|---|---|---|
| Phase 0 | Keep W1 green + Semgrep fix | Done | Pinned `p/default` with `--metrics=off`; safe local source-slice fallback in `normalize.py` replaces `"requires login"`; `selftest.py` and `check-output.py` pass. |
| Phase 1 | Dual graphs + asyncio `TaskEngine` | Done | 12-table Postgres (`001_init.sql`) and SQLite parity stores (`src/gatewright/store/`), atomic `claim_next_intent`, crash-resume `reclaim_stale_intents`, planner/worker wake loop (`src/gatewright/engine/`). |
| Phase 2 | Structured agent roles & LLM router | Done | `GoalsAgent`, `PlannerAgent`, `WorkerAgent`, `ValidatorAgent` (`src/gatewright/agents/`); strong/fast model routing (`ANTHROPIC_API_KEY`/`OPENAI_API_KEY`/`GEMINI_API_KEY`) with deterministic offline fallback; Mode A triage, reachability trace, threat model. |
| Phase 3 | `ToolProxy` + untrusted boundary + sandbox | Done | Hard-banned binary/capability rules enforced in code, argv-prefix allowlist, stripped env, budget caps, per-run nonce untrusted framing, redacted activity logs (`src/gatewright/proxy/`), `--network=none` Docker test sandbox (`sandbox.py`). |
| Phase 4 | Evidence store + fresh validator | Done | `FreshValidator` (`src/gatewright/evidence/`) replays secret matches, code reachability, citations, and HTTP replays without finder reasoning; reports split `Confirmed Findings` vs `Appendix: Unconfirmed & Rejected`. |
| Phase 5 | API + SSE + live console | Done | Shared `GatewrightService` with FastAPI adapter + zero-dependency HTTP/SSE server (`src/gatewright/api/`), React/Vite **Gatewright Bungalow** glassmorphism/neumorphism UI (`frontend/`, built into `src/gatewright/api/static/`) with Daylight Limestone & Evening Hearth themes, CLI `audit` / `scope` / `serve`. |
| Phase 6 | Ownership gate + URL Mode B | Done | `OwnershipGate` (`_gatewright.<domain>` DNS TXT, `/.well-known/gatewright.txt`, meta tag, read-only GitHub token scope check), HMAC-SHA256 signed `ScopeArtifact`, rate-governed passive + safe-active HTTP prober (`src/gatewright/web/prober.py`). |
