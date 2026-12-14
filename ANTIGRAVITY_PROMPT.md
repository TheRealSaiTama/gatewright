# Antigravity prompt: Gatewright → ARTEX-class agentic auditor

Copy everything below the line into Antigravity (open the `D:\Projects\gatewright` workspace first).

---

## Mission

Evolve **Gatewright** from a deterministic scanner wrapper into an **ARTEX-class agentic security auditor**, but only for systems the operator owns. Keep the product name Gatewright. Do **not** clone ARTEX's Go codebase or its C2 / lateral-movement / webshell capabilities. Steal the **architecture**, not the weaponization.

Working directory: this repo (`D:\Projects\gatewright`). Read `PLAN.md` and the existing `src/gatewright/*` before changing anything. Prefer extending the current Python package over a rewrite.

## What ARTEX actually is (target shape)

ARTEX (Autumn-27 / forks such as BaaRai/ARTEX; original repo pulled Oct 2026 after abuse) is **not** "LLM + nuclei". It is:

1. **Closed agent loop** — goals → planner emits **intents** → N **workers** claim one intent each → run real tools → write facts/findings back → graph change wakes the planner again until goals are **proven**.
2. **Dual graphs (Postgres)**
   - **Asset graph** (shared): what exists — domain / subdomain / IP / service / app / endpoint.
   - **Exploration graph** (per task): what was tried — goal / intent / fact / finding / hint, with edges `spawns` / `derived_from` / `yields` / `proves`.
   - **Anchors** link exploration nodes to assets (coverage).
3. **Roles** — `goals` (decompose + constraints), `planner` (dispatch intents only for uncovered directions), `worker` (execute one intent), optional `retester` / validator.
4. **Evidence** — findings attach captured request/response (recording MITM proxy / traffic archive). Retests replay that evidence.
5. **Brakes** — scope/deny gates, argv-prefix allow rules, human approval hooks, token/turn/request budgets, egress noise governor, untrusted framing around every tool result (prompt-injection boundary).
6. **Console** — Next.js UI + SSE live agent tree; backend API + engine loop.

Gatewright today is only Week-1 Mode A: clone repo → gitleaks / trivy / osv-scanner / optional semgrep → normalize → redact → SARIF/HTML/JSON. That is the **deterministic seed layer**, not the product. The product is the loop + dual graphs + evidence gate + ownership gate.

## Non-negotiable Gatewright differences (do not drop these)

These are why Gatewright is not another ARTEX fork that ends up in an FBI FLASH:

1. **Ownership gate first.** No outbound packets to a target without proof of control: DNS TXT `_gatewright.<domain>`, `/.well-known/gatewright.txt`, homepage meta tag with one-time token, or GitHub App / OAuth **read-only** for private repos. Never write scope on GitHub.
2. **Evidence gate in code, not in a prompt.** A finding is `confirmed` only if it has: captured request/response **or** precise code location, a deterministic **replay command**, and expected vs actual. A **validator agent with a fresh context** (no finder reasoning) re-runs the replay. Failures go to an appendix, never the headline count.
3. **Hard-banned in the tool proxy** (argv / capability allowlist, not prompt text): DoS/stress, destructive payloads, credential stuffing, persistence, lateral movement, webshells, C2 beacons, anything past a single proof-of-concept record. Repo mode never executes target code on the host — only inside an ephemeral sandbox with no host net except allowlisted egress.
4. **Local-first.** Operator runs it against their own systems. Hosted hits only verified-owned targets.
5. **Secrets.** Redact to fingerprint + file:line in all artefacts. Raw scanner reports deleted unless `--keep`. Never log live credentials.

## Current repo facts (start from truth)

- Package: `src/gatewright/` — `cli.py`, `audit.py`, `clone.py`, `scanners.py`, `normalize.py`, `redact.py`, `report.py`, `sarif.py`, `models.py`
- Tools cached under `tools/bin` (gitleaks, trivy, osv-scanner)
- Tests: `tests/`, selftest: `scripts/selftest.py`
- Latest Juice Shop run produced hundreds of untriaged findings; Semgrep `--config auto` fails with `SEMGREP_SEND_METRICS=off` — fix that when you touch scanners
- `PLAN.md` build order W1→W6 still applies; jump the **architecture** forward without throwing away W1 scanners

## Build this (phased). Ship each phase working before the next.

### Phase 0 — Keep W1 green
- Fix Semgrep invocation (pinned config or metrics policy that still works offline-ish).
- `python -m gatewright audit <path|url>` and `scripts/selftest.py` must pass.
- Do not break SARIF / HTML / JSON outputs.

### Phase 1 — Dual graphs + task engine (ARTEX core, Python)
Add Postgres schema (SQLAlchemy or raw SQL migrations) for:

- `tasks`, `task_scope`, `goals`, `constraints`
- `assets` + parent links + dedup keys (asset graph)
- `exploration_nodes` + edges (exploration graph)
- `anchors`, `findings`, `finding_evidence`, `activity`, `coverage`

Implement an **Engine** (asyncio):

- On task start: seed goals from CLI/API; run existing deterministic scanners as the first batch of **facts** into the graphs (scanner findings become unconfirmed nodes anchored to file/dependency assets).
- **Planner** loop: read graph overview + coverage; emit 0..N **intents** only for uncovered directions; most wake-ups should emit 0 when done.
- **Worker** pool: claim one intent, execute tools through a **ToolProxy**, write assets/facts/findings + activity, trigger planner wake.
- Persist every planner/worker step so a crash can resume.

Stack stay: **FastAPI + Postgres + Redis queue optional**; LangGraph or a thin custom state machine is fine. Prefer clear modules over framework magic.

### Phase 2 — Agent roles (repo mode first)
Implement LLM roles with tool catalogs (structured tools only):

- `goals` — `set_goals`, `set_constraints`
- `planner` — `add_intent`, `prove_goal` (prove only with evidence refs)
- `worker` — tools: read file slices, search code, run allowlisted scanners, propose `add_finding` with evidence stubs
- `validator` — fresh context; only `replay_finding` / confirm or demote

Start with **repo Mode A** intents only:

- triage false positives from deterministic scanners
- **reachability**: prove sink reachable from untrusted input
- threat-model narrative
- optional fix patch + run tests **inside sandbox only**

Use a strong model for planner/validator, cheap model for parsing tool JSON. Cap tokens, turns, and wall time per task and per intent.

### Phase 3 — ToolProxy + untrusted boundary
- Every shell/HTTP tool call goes through ToolProxy: argv-prefix allowlist, timeout, stripped env, full argv+stdout/stderr log (redacted), budget counters.
- Frame all tool output with a per-run nonce / untrusted markers before it enters any model context (ARTEX ADR-001 style).
- Repo sandbox: Docker (see existing `Dockerfile`); never `pip install` / `npm install` from the target onto the host.

### Phase 4 — Evidence store + validator
- Store evidence blobs (code quote + file:line:col, or HTTP req/resp later).
- `confirmed` requires validator replay success.
- Report headline counts = confirmed only; appendix = unconfirmed / rejected.

### Phase 5 — API + minimal console
- FastAPI: create task, stream SSE events (intent claimed, tool call, finding upsert, goal proved).
- Minimal Next.js or simple HTML live tree is enough for v0; polish later.
- CLI remains first-class: `gatewright audit …` should kick a task through the engine and still write SARIF/HTML.

### Phase 6 — URL mode (only after ownership gate)
- Implement ownership proof + signed `scope.json` (hosts, excluded paths, banned classes, rate cap, time window).
- Passive then safe-active tools behind ToolProxy.
- Deep / intrusive classes stay behind explicit opt-in **and** verified ownership **and** still hard-banned for destructive classes.

## Explicitly out of scope forever (reject if tempted)

- Cobalt Strike–style C2, reverse shells, persistence, credential dumping for lateral use
- Active Directory domain domination playbooks as autonomous defaults
- Deploying webshells or backdoors
- Hitting third-party hosts without ownership proof
- Copying ARTEX PRO / ScopeWeaver proprietary bits
- Renaming the product to Artex/ARTEX

## How to work in Antigravity

1. Inventory the repo; summarize gaps vs this prompt in a short `PROGRESS.md`.
2. Implement Phase 0 fixes + Phase 1 schema/engine skeleton first.
3. After each phase: run tests + selftest; show a dry-run on a tiny fixture repo (not only Juice Shop).
4. Keep commits small and reversible. Update `PLAN.md` only when architecture decisions change.
5. When an LLM API key is needed, read from env (`OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / etc.) — never commit keys.
6. If blocked, leave a clear `BLOCKED.md` with the exact error and the next safe step.

## Definition of done for "close to ARTEX"

Gatewright is "close" when:

- A repo audit is a **task** with goals, not a one-shot script.
- A planner/worker loop explores, writes to dual graphs, and stops when goals are proved or budgets exhaust.
- Deterministic scanners are just the first fact sources feeding that loop.
- Findings that reach the headline have validator-backed evidence.
- Ownership gate blocks any non-repo network target.
- ToolProxy makes banned classes impossible even if a model asks for them.

Start now with Phase 0 + Phase 1. Do not skip ahead to a flashy UI.
