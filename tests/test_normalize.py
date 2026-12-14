from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gatewright.normalize import from_gitleaks, from_osv, from_semgrep, from_trivy


class NormalizeTests(unittest.TestCase):
    def test_from_gitleaks_masks_match_and_fingerprints_raw_secret(self) -> None:
        raw_secret = "ghp_" + "Z9y8X7w6" * 4 + "V5u4"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            report = Path(tmp) / "gitleaks.json"
            report.write_text(
                json.dumps(
                    [
                        {
                            "RuleID": "github-pat",
                            "Description": "GitHub Personal Access Token",
                            "File": str(root / "app" / "cfg.py"),
                            "StartLine": 4,
                            "EndLine": 4,
                            "Secret": raw_secret,
                            "Match": f'TOKEN = "{raw_secret}"',
                            "References": ["https://example.com/ref", "javascript:alert(1)"],
                        },
                        {
                            "RuleID": "private-key",
                            "Description": "Asymmetric Private Key",
                            "File": "keys/id_rsa",
                            "StartLine": 1,
                            "EndLine": 5,
                            "Secret": "-----BEGIN RSA " + "PRIVATE KEY-----\nabc\n-----END RSA " + "PRIVATE KEY-----",
                            "Match": "-----BEGIN RSA " + "PRIVATE KEY-----",
                        },
                    ]
                ),
                encoding="utf-8",
            )
            findings = from_gitleaks(report, root)

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].file, "app/cfg.py")
        self.assertEqual(findings[0].severity, "high")
        self.assertIsNotNone(findings[0].secret_fingerprint)
        self.assertNotIn(raw_secret, findings[0].snippet or "")
        self.assertEqual(findings[0].references, ("https://example.com/ref",))
        self.assertEqual(findings[1].severity, "critical")

    def test_from_trivy_renders_code_lines_cleanly_without_ansi_or_dict_repr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            report = Path(tmp) / "trivy.json"
            report.write_text(
                json.dumps(
                    {
                        "Results": [
                            {
                                "Target": "infra/main.tf",
                                "Misconfigurations": [
                                    {
                                        "ID": "AWS-0054",
                                        "Title": "Use of plain HTTP.",
                                        "Severity": "CRITICAL",
                                        "Message": "Listener does not use HTTPS.",
                                        "CauseMetadata": {
                                            "StartLine": 10,
                                            "EndLine": 12,
                                            "PrimaryURL": "https://avd.aquasec.com/misconfig/aws-0054",
                                            "Code": {
                                                "Lines": [
                                                    {
                                                        "Number": 10,
                                                        "Content": 'resource "aws_lb_listener" "http" {',
                                                        "Highlighted": "\x1b[38;5;33mresource\x1b[0m",
                                                        "Truncated": False,
                                                    },
                                                    {
                                                        "Number": 11,
                                                        "Content": '  protocol = "HTTP"',
                                                        "Truncated": False,
                                                    },
                                                ]
                                            },
                                        },
                                    }
                                ],
                                "Secrets": [
                                    {
                                        "RuleID": "generic-api-key",
                                        "Title": "Generic API Key",
                                        "Severity": "HIGH",
                                        "StartLine": 3,
                                        "EndLine": 3,
                                        "Match": "",
                                        "Code": {
                                            "Lines": [
                                                {
                                                    "Number": 3,
                                                    "Content": 'api_key = "my_secret_value_12345"',
                                                }
                                            ]
                                        },
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            findings = from_trivy(report, root)

        self.assertEqual(len(findings), 2)
        by_rule = {f.rule_id: f for f in findings}
        mis = by_rule["AWS-0054"]
        self.assertEqual(mis.severity, "critical")
        self.assertEqual(
            mis.snippet,
            '10: resource "aws_lb_listener" "http" {\n11:   protocol = "HTTP"',
        )
        self.assertNotIn("Highlighted", mis.snippet or "")
        self.assertNotIn("\x1b", mis.snippet or "")

        sec = by_rule["generic-api-key"]
        self.assertEqual(sec.snippet, '3: api_key = "[REDACTED]"')
        self.assertNotIn("my_secret_value_12345", sec.snippet or "")

    def test_from_osv_uses_group_max_severity_for_cvss_vectors_and_extracts_cwe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            report = Path(tmp) / "osv.json"
            report.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "source": {"path": str(root / "package-lock.json")},
                                "packages": [
                                    {
                                        "package": {"name": "lodash", "version": "4.17.20"},
                                        "groups": [
                                            {
                                                "ids": ["GHSA-35jh-r3h4-6jhm"],
                                                "aliases": ["CVE-2021-23337"],
                                                "max_severity": "7.2",
                                            }
                                        ],
                                        "vulnerabilities": [
                                            {
                                                "id": "GHSA-35jh-r3h4-6jhm",
                                                "summary": "Command Injection in lodash",
                                                "severity": [
                                                    {
                                                        "type": "CVSS_V3",
                                                        "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
                                                    }
                                                ],
                                                "database_specific": {
                                                    "cwe_ids": ["CWE-77", "CWE-94"]
                                                },
                                                "references": [
                                                    {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"},
                                                    {"url": "javascript:alert(1)"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            findings = from_osv(report, root)

        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.file, "package-lock.json")
        self.assertEqual(f.severity, "high")
        self.assertEqual(f.cwe, ("CWE-77", "CWE-94"))
        self.assertEqual(f.references, ("https://nvd.nist.gov/vuln/detail/CVE-2021-23337",))

    def test_from_semgrep_normalizes_and_sanitizes(self) -> None:
        fake_secret = "very_" + "secret_abc123"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            report = Path(tmp) / "semgrep.json"
            report.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "check_id": "python.lang.security.audit.exec-detected",
                                "path": str(root / "app.py"),
                                "start": {"line": 12},
                                "end": {"line": 12},
                                "extra": {
                                    "severity": "ERROR",
                                    "message": f"Dangerous exec() with token = '{fake_secret}'",
                                    "lines": "exec(user_input)",
                                    "metadata": {
                                        "shortDescription": "Exec detected",
                                        "cwe": ["CWE-78"],
                                        "references": ["https://semgrep.dev/r/exec", "data:text/html,hi"],
                                    },
                                },
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            findings = from_semgrep(report, root)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].file, "app.py")
        self.assertNotIn(fake_secret, findings[0].message)
        self.assertEqual(findings[0].references, ("https://semgrep.dev/r/exec",))

    def test_from_semgrep_reads_local_slice_when_lines_requires_login(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "vuln.py").write_text(
                "x = 1\neval(user_input)\nz = 3\n", encoding="utf-8"
            )
            report = Path(tmp) / "semgrep.json"
            report.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "check_id": "python.lang.security.audit.eval-detected",
                                "path": str(root / "vuln.py"),
                                "start": {"line": 2},
                                "end": {"line": 2},
                                "extra": {
                                    "severity": "WARNING",
                                    "message": "Detected eval()",
                                    "lines": "requires login",
                                },
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            findings = from_semgrep(report, root)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].snippet, "2: eval(user_input)")
