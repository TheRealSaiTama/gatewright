"""Ownership gate: verify operator control before any outbound target action."""

from __future__ import annotations

import html.parser
import json
import secrets
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

from gatewright.ownership.scope import ScopeArtifact, sign_scope


class OwnershipError(PermissionError):
    pass


@dataclass(frozen=True)
class OwnershipChallenge:
    domain: str
    token: str
    dns_record_name: str
    well_known_path: str = "/.well-known/gatewright.txt"
    meta_tag_name: str = "gatewright-verification"


class _MetaExtractor(html.parser.HTMLParser):
    def __init__(self, target_name: str) -> None:
        super().__init__()
        self.target_name = target_name.lower()
        self.contents: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if attr_map.get("name", "").lower() == self.target_name and attr_map.get("content"):
            self.contents.append(attr_map["content"])


def default_http_fetch(url: str, timeout: float = 10.0) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Gatewright-OwnershipGate/0.1"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(256 * 1024).decode("utf-8", errors="replace")
            return int(resp.status), body
    except urllib.error.HTTPError as exc:
        return int(exc.code), ""
    except (urllib.error.URLError, OSError):
        return 0, ""


def default_dns_txt_lookup(fqdn: str) -> list[str]:
    """Query TXT records using nslookup/dig without shell=True."""
    for cmd in (
        ["nslookup", "-type=TXT", fqdn],
        ["dig", "+short", "TXT", fqdn],
    ):
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            if res.returncode == 0 and res.stdout:
                return [line.strip().strip('"') for line in res.stdout.splitlines() if line.strip()]
        except (OSError, subprocess.SubprocessError):
            continue
    return []


class OwnershipGate:
    """Verifies target ownership and issues signed ScopeArtifacts."""

    def __init__(
        self,
        *,
        http_fetch: Callable[[str], tuple[int, str]] | None = None,
        dns_lookup: Callable[[str], list[str]] | None = None,
        signing_key: bytes | None = None,
    ) -> None:
        self._http_fetch = http_fetch or default_http_fetch
        self._dns_lookup = dns_lookup or default_dns_txt_lookup
        self._signing_key = signing_key

    def create_challenge(self, target_url: str) -> OwnershipChallenge:
        parsed = urlparse(target_url)
        host = (parsed.hostname or target_url).strip().lower()
        if not host:
            raise OwnershipError("cannot create ownership challenge: empty host")
        token = f"gw-verify-{secrets.token_hex(16)}"
        return OwnershipChallenge(
            domain=host,
            token=token,
            dns_record_name=f"_gatewright.{host}",
        )

    def verify_url_target(
        self,
        *,
        task_id: str,
        target_url: str,
        method: str,
        expected_token: str,
        excluded_paths: list[str] | None = None,
        rate_limit_rps: float = 2.0,
        deep_opt_in: bool = False,
    ) -> ScopeArtifact:
        parsed = urlparse(target_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise OwnershipError(f"invalid URL target: {target_url!r}")
        host = parsed.hostname.lower()
        base = f"{parsed.scheme}://{parsed.netloc}"

        verified = False
        evidence: dict[str, Any] = {"method": method, "host": host, "verified": False}

        if method == "dns_txt":
            fqdn = f"_gatewright.{host}"
            records = self._dns_lookup(fqdn)
            verified = any(expected_token in rec for rec in records)
            evidence["record"] = fqdn
        elif method == "well_known":
            probe_url = f"{base}/.well-known/gatewright.txt"
            status, body = self._http_fetch(probe_url)
            verified = status == 200 and expected_token in body
            evidence["probe_url"] = probe_url
            evidence["http_status"] = status
        elif method == "meta_tag":
            status, body = self._http_fetch(f"{base}/")
            extractor = _MetaExtractor("gatewright-verification")
            if status == 200 and body:
                extractor.feed(body)
            verified = any(expected_token in content for content in extractor.contents)
            evidence["probe_url"] = f"{base}/"
            evidence["http_status"] = status
        else:
            raise OwnershipError(f"unsupported verification method: {method!r}")

        if not verified:
            raise OwnershipError(
                f"ownership verification failed for {host} via {method}"
            )

        evidence["verified"] = True
        artifact = ScopeArtifact(
            task_id=task_id,
            mode="url",
            allowed_hosts=[host],
            excluded_paths=list(excluded_paths or []),
            rate_limit_rps=rate_limit_rps,
            deep_opt_in=deep_opt_in,
            ownership_proof=evidence,
        )
        return sign_scope(artifact, signing_key=self._signing_key)

    @staticmethod
    def verify_github_readonly_token(headers: dict[str, str]) -> None:
        """Reject tokens that carry write/admin repo scopes for private repo auth."""
        raw_scopes = headers.get("X-OAuth-Scopes") or headers.get("x-oauth-scopes") or ""
        scopes = {s.strip().lower() for s in raw_scopes.split(",") if s.strip()}
        write_scopes = {"repo", "public_repo", "write:org", "admin:org", "delete_repo"}
        bad = scopes & write_scopes
        if bad:
            raise OwnershipError(
                f"refusing GitHub token with write scopes {sorted(bad)}; read-only required"
            )

    def issue_repo_scope(self, *, task_id: str, target: str) -> ScopeArtifact:
        artifact = ScopeArtifact(
            task_id=task_id,
            mode="repo",
            allowed_hosts=[],
            excluded_paths=[],
            rate_limit_rps=2.0,
            deep_opt_in=False,
            ownership_proof={"method": "repo_read_only", "target": target, "verified": True},
        )
        return sign_scope(artifact, signing_key=self._signing_key)
