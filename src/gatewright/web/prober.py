"""Safe URL Mode B reconnaissance & HTTP checks strictly gated by ToolProxy."""

from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from gatewright.proxy.tool_proxy import ToolBlockedError, ToolProxy

_HREF_RE = re.compile(r"""(?:href|src|action)=["']([^"'#]+)["']""", re.IGNORECASE)


@dataclass
class WebFindingProposal:
    rule_id: str
    title: str
    severity: str
    message: str
    url: str
    evidence_kind: str
    replay_command: str
    expected: str
    actual: str
    http_request: str
    http_response: str
    cwe: tuple[str, ...] = ()


class WebProber:
    def __init__(self, proxy: ToolProxy) -> None:
        self.proxy = proxy

    async def resolve_host_ips(self, target_url: str) -> list[str]:
        parsed = urlparse(target_url)
        host = (parsed.hostname or "").strip()
        if not host:
            return []

        def _lookup() -> list[str]:
            try:
                infos = socket.getaddrinfo(host, None)
                return sorted({info[4][0] for info in infos if info and info[4]})
            except OSError:
                return []

        return await asyncio.to_thread(_lookup)

    async def probe_headers_and_cors(self, target_url: str) -> list[WebFindingProposal]:
        proposals: list[WebFindingProposal] = []
        res = await self.proxy.http_request(
            target_url,
            method="GET",
            headers={"Origin": "https://evil.gatewright.invalid"},
            actor="worker",
        )
        if res.status_code == 0:
            return proposals

        lower_headers = {k.lower(): v for k, v in res.headers.items()}
        parsed = urlparse(target_url)

        # 1. Missing Clickjacking protection
        csp = lower_headers.get("content-security-policy", "")
        xfo = lower_headers.get("x-frame-options", "")
        if not xfo and "frame-ancestors" not in csp.lower():
            proposals.append(
                WebFindingProposal(
                    rule_id="web-missing-frame-protection",
                    title="Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
                    severity="low",
                    message="Response omits both X-Frame-Options and CSP frame-ancestors.",
                    url=target_url,
                    evidence_kind="http_replay",
                    replay_command=f"curl -i -sS {target_url}",
                    expected="HTTP 200",
                    actual=f"HTTP {res.status_code}, X-Frame-Options absent, CSP={csp or 'absent'}",
                    http_request=res.raw_request,
                    http_response=res.raw_response,
                    cwe=("CWE-1021",),
                )
            )

        # 2. Missing HSTS on HTTPS
        if parsed.scheme == "https" and "strict-transport-security" not in lower_headers:
            proposals.append(
                WebFindingProposal(
                    rule_id="web-missing-hsts",
                    title="Missing Strict-Transport-Security header on HTTPS endpoint",
                    severity="medium",
                    message="HTTPS endpoint does not advertise Strict-Transport-Security.",
                    url=target_url,
                    evidence_kind="http_replay",
                    replay_command=f"curl -i -sS {target_url}",
                    expected="HTTP 200",
                    actual=f"HTTP {res.status_code}, Strict-Transport-Security absent",
                    http_request=res.raw_request,
                    http_response=res.raw_response,
                    cwe=("CWE-319",),
                )
            )

        # 3. Missing X-Content-Type-Options
        if lower_headers.get("x-content-type-options", "").lower() != "nosniff":
            proposals.append(
                WebFindingProposal(
                    rule_id="web-missing-nosniff",
                    title="Missing X-Content-Type-Options: nosniff",
                    severity="info",
                    message="Response does not set X-Content-Type-Options: nosniff.",
                    url=target_url,
                    evidence_kind="http_replay",
                    replay_command=f"curl -i -sS {target_url}",
                    expected="HTTP ",
                    actual=f"HTTP {res.status_code}, X-Content-Type-Options={lower_headers.get('x-content-type-options', 'absent')}",
                    http_request=res.raw_request,
                    http_response=res.raw_response,
                    cwe=("CWE-16",),
                )
            )

        # 4. Permissive CORS reflection
        acao = lower_headers.get("access-control-allow-origin", "")
        acac = lower_headers.get("access-control-allow-credentials", "").lower()
        if acao == "https://evil.gatewright.invalid" or (acao == "*" and acac == "true"):
            sev = "high" if acac == "true" else "medium"
            proposals.append(
                WebFindingProposal(
                    rule_id="web-permissive-cors",
                    title="Permissive CORS origin reflection",
                    severity=sev,
                    message=f"Server returned Access-Control-Allow-Origin: {acao!r} (credentials={acac or 'false'}).",
                    url=target_url,
                    evidence_kind="http_replay",
                    replay_command=f"curl -i -sS -H 'Origin: https://evil.gatewright.invalid' {target_url}",
                    expected="Access-Control-Allow-Origin",
                    actual=f"Access-Control-Allow-Origin={acao}, Access-Control-Allow-Credentials={acac}",
                    http_request=res.raw_request,
                    http_response=res.raw_response,
                    cwe=("CWE-942",),
                )
            )

        # 5. Insecure Set-Cookie flags
        set_cookie = lower_headers.get("set-cookie", "")
        if set_cookie:
            sc_lower = set_cookie.lower()
            missing_flags: list[str] = []
            if "httponly" not in sc_lower:
                missing_flags.append("HttpOnly")
            if parsed.scheme == "https" and "secure" not in sc_lower:
                missing_flags.append("Secure")
            if "samesite" not in sc_lower:
                missing_flags.append("SameSite")
            if missing_flags:
                proposals.append(
                    WebFindingProposal(
                        rule_id="web-cookie-missing-flags",
                        title=f"Set-Cookie missing {', '.join(missing_flags)}",
                        severity="medium",
                        message=f"Cookie set without protective flags: {', '.join(missing_flags)}.",
                        url=target_url,
                        evidence_kind="http_replay",
                        replay_command=f"curl -i -sS {target_url}",
                        expected="Set-Cookie",
                        actual=f"Set-Cookie present without {', '.join(missing_flags)}",
                        http_request=res.raw_request,
                        http_response=res.raw_response,
                        cwe=("CWE-614",),
                    )
                )

        return proposals

    async def discover_endpoints(self, target_url: str) -> list[str]:
        endpoints: set[str] = set()
        for path in ("/", "/robots.txt", "/sitemap.xml"):
            candidate = urljoin(target_url.rstrip("/") + "/", path.lstrip("/"))
            try:
                res = await self.proxy.http_request(candidate, method="GET", actor="worker")
            except ToolBlockedError:
                continue
            if res.status_code == 0 or res.status_code >= 500:
                continue
            endpoints.add(urlparse(candidate).path or "/")
            if path == "/":
                for raw in _HREF_RE.findall(res.body)[:40]:
                    joined = urljoin(candidate, raw)
                    p = urlparse(joined)
                    if p.netloc == urlparse(target_url).netloc:
                        endpoints.add(p.path or "/")
            elif path == "/robots.txt":
                for line in res.body.splitlines():
                    if line.lower().startswith(("allow:", "disallow:")):
                        val = line.split(":", 1)[1].strip()
                        if val.startswith("/"):
                            endpoints.add(val)
        return sorted(endpoints)[:50]
