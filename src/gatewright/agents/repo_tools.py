"""Safe, boundary-enforced repository inspection tools for workers & validator."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from gatewright.proxy.tool_proxy import ToolProxy
from gatewright.redact import find_secret_kinds, HIGH_CONFIDENCE, mask_text

_IGNORE_DIRS = frozenset({".git", "node_modules", ".venv", "__pycache__", "dist", "build"})

_TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|specs?|__tests__|__mocks__|fixtures?|examples?|samples?|codefixes|testdata)/"
    r"|\.(?:test|spec)\.[A-Za-z0-9]+$",
    re.IGNORECASE,
)

_ENTRY_POINT_RE = re.compile(
    r"(?:@(?:app|router|bp|blueprint)\.(?:route|get|post|put|delete|patch)"
    r"|\b(?:app|router)\.(?:get|post|put|delete|patch|use)\("
    r"|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|handler)"
    r"|\bdef\s+main\("
    r"|if\s+__name__\s*==\s*['\"]__main__['\"]"
    r"|\b(?:request\.(?:args|form|json|data|headers|cookies|GET|POST)|req\.(?:body|query|params|headers)|sys\.argv|input\())"
)

_UNTRUSTED_INPUT_RE = re.compile(
    r"\b(?:request\.(?:args|form|json|data|values|files|headers|cookies|GET|POST)"
    r"|req\.(?:body|query|params|headers|cookies)"
    r"|user_?input|untrusted|sys\.argv|os\.environ|input\()\b"
)


@dataclass(frozen=True)
class CodeMatch:
    file: str
    line: int
    text: str


class RepoToolkit:
    """Strictly read-only inspection inside cloned repo with secret masking and framing."""

    def __init__(self, repo: Path, proxy: ToolProxy) -> None:
        self.repo = repo.resolve()
        self.proxy = proxy

    def _safe_path(self, rel_path: str) -> Path | None:
        if not rel_path:
            return None
        try:
            candidate = (self.repo / rel_path).resolve()
            if not candidate.is_relative_to(self.repo) or candidate.is_symlink():
                return None
            return candidate if candidate.is_file() else None
        except OSError:
            return None

    def is_test_or_fixture_path(self, rel_path: str | None) -> bool:
        if not rel_path:
            return False
        norm = rel_path.replace("\\", "/")
        return bool(_TEST_PATH_RE.search(norm))

    def list_tree(self, *, max_files: int = 400) -> list[str]:
        files: list[str] = []
        for root, dirs, names in os.walk(self.repo):
            dirs[:] = sorted(d for d in dirs if d not in _IGNORE_DIRS and not (Path(root) / d).is_symlink())
            for name in sorted(names):
                full = Path(root) / name
                if full.is_symlink():
                    continue
                try:
                    rel = full.relative_to(self.repo).as_posix()
                except ValueError:
                    continue
                files.append(rel)
                if len(files) >= max_files:
                    return files
        return files

    def read_file_slice(
        self, rel_path: str, start_line: int = 1, end_line: int = 40
    ) -> tuple[str, str]:
        """Returns (masked_plain_slice, untrusted_framed_slice)."""
        target = self._safe_path(rel_path)
        if target is None:
            msg = f"file not found or outside repo root: {rel_path}"
            return "", self.proxy.frame_untrusted(msg, source=f"file:{rel_path}")
        try:
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return "", self.proxy.frame_untrusted(str(exc), source=f"file:{rel_path}")
        lo = max(1, start_line)
        hi = min(len(lines), max(lo, end_line), lo + 120)
        if lo > len(lines):
            return "", self.proxy.frame_untrusted("", source=f"file:{rel_path}")
        plain = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(lo, hi + 1))
        masked = mask_text(plain) or ""
        return masked, self.proxy.frame_untrusted(
            masked, source=f"file:{rel_path}:{lo}-{hi}"
        )

    def line_has_secret_pattern(self, rel_path: str, line: int) -> tuple[bool, list[str]]:
        """Check whether a line matches credential patterns without returning the secret."""
        target = self._safe_path(rel_path)
        if target is None or line < 1:
            return False, []
        try:
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return False, []
        if line > len(lines):
            return False, []
        kinds = find_secret_kinds(lines[line - 1])
        high = [k for k in kinds if k in HIGH_CONFIDENCE]
        return bool(kinds), high or kinds

    def search_code(
        self, pattern: str, *, max_matches: int = 25, regex: bool = False
    ) -> tuple[list[CodeMatch], str]:
        compiled = (
            re.compile(pattern, re.IGNORECASE)
            if regex
            else re.compile(re.escape(pattern), re.IGNORECASE)
        )
        matches: list[CodeMatch] = []
        for rel in self.list_tree(max_files=600):
            target = self._safe_path(rel)
            if target is None or target.stat().st_size > 512 * 1024:
                continue
            try:
                text = target.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for idx, line_text in enumerate(text.splitlines(), start=1):
                if compiled.search(line_text):
                    matches.append(
                        CodeMatch(
                            file=rel,
                            line=idx,
                            text=(mask_text(line_text.strip()) or "")[:200],
                        )
                    )
                    if len(matches) >= max_matches:
                        framed = self.proxy.frame_untrusted(
                            "\n".join(f"{m.file}:{m.line}: {m.text}" for m in matches),
                            source=f"search:{pattern}",
                        )
                        return matches, framed
        framed = self.proxy.frame_untrusted(
            "\n".join(f"{m.file}:{m.line}: {m.text}" for m in matches),
            source=f"search:{pattern}",
        )
        return matches, framed

    def trace_reachability(
        self, rel_path: str, sink_line: int | None
    ) -> dict[str, object]:
        """Static heuristic reachability trace from entry point / untrusted input to sink."""
        target = self._safe_path(rel_path)
        if target is None:
            return {
                "reachable": "unverified",
                "reason": "target file missing from workspace",
                "entry_points": [],
                "quote": "",
            }
        try:
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return {
                "reachable": "unverified",
                "reason": str(exc),
                "entry_points": [],
                "quote": "",
            }

        lo = max(1, (sink_line or 1) - 10)
        hi = min(len(lines), (sink_line or 1) + 5)
        window = "\n".join(lines[lo - 1 : hi])
        quote, _ = self.read_file_slice(rel_path, lo, hi)

        file_entries: list[str] = []
        for idx, txt in enumerate(lines, start=1):
            if _ENTRY_POINT_RE.search(txt):
                file_entries.append(f"{rel_path}:{idx}: {mask_text(txt.strip())}")
                if len(file_entries) >= 5:
                    break

        if self.is_test_or_fixture_path(rel_path):
            return {
                "reachable": "unreachable",
                "reason": "finding is inside test/fixture/example code rather than production path",
                "entry_points": file_entries,
                "quote": quote,
            }

        if _UNTRUSTED_INPUT_RE.search(window) or file_entries:
            return {
                "reachable": "reachable",
                "reason": "sink is in a production module with direct untrusted-input or request entry-point flow",
                "entry_points": file_entries,
                "quote": quote,
            }

        # Check callers across repo by module stem / function name near sink.
        func_name = self._enclosing_function_name(lines, sink_line or 1)
        callers: list[str] = []
        if func_name and len(func_name) > 2:
            matches, _ = self.search_code(rf"\b{re.escape(func_name)}\s*\(", max_matches=8, regex=True)
            for m in matches:
                if m.file != rel_path and not self.is_test_or_fixture_path(m.file):
                    callers.append(f"{m.file}:{m.line}: {m.text}")
        if callers:
            return {
                "reachable": "reachable",
                "reason": f"enclosing function {func_name}() is invoked from {callers[0]}",
                "entry_points": callers[:4],
                "quote": quote,
            }

        return {
            "reachable": "unverified",
            "reason": "no direct untrusted input or external caller traced statically",
            "entry_points": [],
            "quote": quote,
        }

    def _enclosing_function_name(self, lines: list[str], line_no: int) -> str | None:
        pat = re.compile(r"^\s*(?:async\s+)?(?:def|function)\s+([A-Za-z_][A-Za-z0-9_]*)")
        for idx in range(min(line_no, len(lines)) - 1, -1, -1):
            match = pat.match(lines[idx])
            if match:
                return match.group(1)
        return None
