from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gatewright.clone import CloneError, clean_env, clone, validate_target


class ValidateTargetTests(unittest.TestCase):
    def test_accepts_https_and_local_paths(self) -> None:
        self.assertEqual(
            validate_target("https://github.com/juice-shop/juice-shop"),
            "https://github.com/juice-shop/juice-shop",
        )
        self.assertEqual(validate_target("  /tmp/my repo  "), "/tmp/my repo")

    def test_rejects_dangerous_inputs(self) -> None:
        bad = [
            "",
            "   ",
            "-u./evil",
            "--upload-pack=evil",
            "http://example.com/repo",
            "HTTP://example.com/repo",
            "git://example.com/repo",
            "ssh://git@example.com/repo",
            "git@github.com:org/repo.git",
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "ftp://example.com/repo",
            "https://github.com/org/repo name",
            "https://github.com/org/repo\n--evil",
            "/tmp/repo\x00bad",
        ]
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(CloneError):
                    validate_target(value)


class CleanEnvTests(unittest.TestCase):
    def test_strips_secrets_and_isolates_home(self) -> None:
        sandbox = Path(tempfile.gettempdir()) / "gatewright-test-home"
        with mock.patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "ghp_secret",
                "AWS_SECRET_ACCESS_KEY": "supersecret",
                "GIT_ASKPASS": "/bin/evil",
            },
        ):
            env = clean_env(sandbox)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertEqual(env["HOME"], str(sandbox))
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["GIT_ASKPASS"], "")
        if os.name == "nt":
            self.assertEqual(env["USERPROFILE"], str(sandbox))
            self.assertIn("SYSTEMROOT", env)


class CloneTests(unittest.TestCase):
    def test_clones_local_repo_without_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "README.md").write_text("hello", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=src, check=True)
            subprocess.run(["git", "add", "."], cwd=src, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.email=test@localhost",
                    "-c",
                    "user.name=test",
                    "commit",
                    "-qm",
                    "init",
                ],
                cwd=src,
                check=True,
            )
            dest = root / "dest"
            clone(str(src), dest)
            self.assertTrue((dest / "README.md").is_file())
            hooks_cfg = subprocess.run(
                ["git", "-C", str(dest), "config", "--get", "core.hooksPath"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(hooks_cfg.stdout.strip(), "/dev/null")
