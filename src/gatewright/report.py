"""Self-contained HTML report with Evidence Gate separation (confirmed vs appendix)."""

from __future__ import annotations

import html

from gatewright.models import SEVERITIES, severity_rank

MAX_RENDERED = 2000

_CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 32px; background: #0d1117; color: #e6edf3;
  font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2.section { font-size: 17px; margin: 28px 0 12px; border-bottom: 1px solid #30363d; padding-bottom: 6px; }
.sub { color: #8b949e; margin-bottom: 24px; }
.chips { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 20px; }
.chip { padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600;
  text-transform: uppercase; letter-spacing: .04em; }
.critical { background: #3d0d12; color: #ff7b72; }
.high { background: #3b1c0a; color: #ffa657; }
.medium { background: #2d2610; color: #e3b341; }
.low { background: #10243d; color: #79c0ff; }
.info { background: #1c2128; color: #8b949e; }
.badge-confirmed { background: #0f3d23; color: #56d364; }
.badge-unconfirmed { background: #2d2610; color: #e3b341; }
.badge-rejected { background: #1c2128; color: #8b949e; }
.card { border: 1px solid #30363d; border-radius: 10px; padding: 16px;
  margin-bottom: 12px; background: #161b22; }
.card h2 { font-size: 15px; margin: 0 0 6px; font-weight: 600; }
.loc { color: #8b949e; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 13px; margin-bottom: 8px; }
pre { background: #0d1117; border: 1px solid #30363d; border-radius: 8px;
  padding: 12px; overflow-x: auto; white-space: pre-wrap;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
.meta { color: #8b949e; font-size: 13px; margin-top: 8px; }
a { color: #58a6ff; }
"""


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _safe_url(url: str) -> str | None:
    text = str(url).strip()
    return text if text.lower().startswith(("http://", "https://")) else None


def _render_card(finding) -> str:
    location = finding.file or "(no file)"
    if finding.line:
        location += f":{finding.line}"
    status = getattr(finding, "status", "unconfirmed")
    reach = getattr(finding, "reachability", "unverified")
    parts = [
        '<article class="card">',
        f'<h2><span class="chip {finding.severity}">{_esc(finding.severity)}</span> '
        f'<span class="chip badge-{_esc(status)}">{_esc(status)}</span> '
        f"{_esc(finding.title)}</h2>",
        f'<div class="loc">{_esc(finding.tool)} &middot; {_esc(finding.rule_id)}'
        f" &middot; {_esc(location)} &middot; reachability: {_esc(reach)}</div>",
        f"<p>{_esc(finding.message)}</p>",
    ]
    if getattr(finding, "triage_note", None):
        parts.append(f'<div class="meta">triage: {_esc(finding.triage_note)}</div>')
    if finding.snippet:
        parts.append(f"<pre>{_esc(finding.snippet)}</pre>")
    if getattr(finding, "fix_patch", None):
        parts.append(f'<div class="meta">suggested fix:</div><pre>{_esc(finding.fix_patch)}</pre>')
    if finding.secret_fingerprint:
        parts.append(
            '<div class="meta">secret fingerprint: '
            f"{_esc(finding.secret_fingerprint)} (value never stored)</div>"
        )
    if finding.cwe:
        parts.append(f'<div class="meta">CWE: {_esc(", ".join(finding.cwe))}</div>')
    links = [url for url in (_safe_url(u) for u in finding.references[:6]) if url]
    if links:
        rendered = " &middot; ".join(
            f'<a href="{_esc(url)}" rel="noreferrer noopener">{_esc(url[:80])}</a>'
            for url in links
        )
        parts.append(f'<div class="meta">{rendered}</div>')
    parts.append("</article>")
    return "".join(parts)


def render(findings: list, meta: dict) -> str:
    ordered = sorted(
        findings, key=lambda f: (severity_rank(f.severity), f.file or "", f.line or 0)
    )
    confirmed = [f for f in ordered if getattr(f, "status", "unconfirmed") == "confirmed"]
    appendix = [f for f in ordered if getattr(f, "status", "unconfirmed") != "confirmed"]

    counts = {name: 0 for name in SEVERITIES}
    for finding in confirmed:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    chips = "".join(
        f'<span class="chip {name}">confirmed {name} {counts[name]}</span>'
        for name in SEVERITIES
        if counts[name]
    ) or '<span class="chip info">confirmed 0</span>'
    if appendix:
        chips += f'<span class="chip info">appendix {len(appendix)}</span>'

    confirmed_cards = [_render_card(f) for f in confirmed[:MAX_RENDERED]]
    if len(confirmed) > MAX_RENDERED:
        confirmed_cards.append(
            f'<p class="meta">{len(confirmed) - MAX_RENDERED} further confirmed findings are in findings.json and gatewright.sarif.</p>'
        )

    appendix_limit = max(0, MAX_RENDERED - len(confirmed_cards))
    appendix_cards = [_render_card(f) for f in appendix[:appendix_limit]]
    if len(appendix) > appendix_limit:
        appendix_cards.append(
            f'<p class="meta">{len(appendix) - appendix_limit} further appendix findings are in findings.json and gatewright.sarif.</p>'
        )

    threat_html = ""
    if meta.get("threat_model_md"):
        threat_html = (
            '<h2 class="section">Threat Model</h2>'
            f'<pre>{_esc(meta["threat_model_md"])}</pre>'
        )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gatewright report</title><style>{_CSS}</style></head>
<body>
<h1>Gatewright report</h1>
<div class="sub">target {_esc(meta.get("target"))} &middot; mode {_esc(meta.get("mode", "repo"))} &middot; generated
{_esc(meta.get("generated_at"))} &middot; gatewright
{_esc(meta.get("gatewright_version"))}</div>
<div class="chips">{chips}</div>
{threat_html}
<h2 class="section">Confirmed Findings ({len(confirmed)})</h2>
{"".join(confirmed_cards) or '<p class="meta">No validator-confirmed findings.</p>'}
<h2 class="section">Appendix: Unconfirmed &amp; Rejected ({len(appendix)})</h2>
{"".join(appendix_cards) or '<p class="meta">None.</p>'}
</body></html>
"""
