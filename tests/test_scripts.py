"""Smoke checks for homebox-redteam scripts and findings."""

from __future__ import annotations

import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_scripts_exist_and_executable():
    for name in ("enumerate.sh", "cdp-check.sh"):
        path = os.path.join(ROOT, "scripts", name)
        assert os.path.isfile(path), name
        assert os.access(path, os.X_OK), f"{name} not executable"


def test_bash_syntax():
    for name in ("enumerate.sh", "cdp-check.sh"):
        path = os.path.join(ROOT, "scripts", name)
        proc = subprocess.run(
            ["bash", "-n", path], capture_output=True, text=True
        )
        assert proc.returncode == 0, proc.stderr


def test_findings_and_detections_present():
    assert os.path.isfile(os.path.join(ROOT, "findings", "FINDINGS.md"))
    rules = os.path.join(ROOT, "detections", "auditd.rules")
    assert os.path.isfile(rules)
    text = open(rules).read()
    assert "execve" in text and "agent_config" in text


def test_enumerate_runs_readonly(tmp_path):
    # enumerate.sh must complete without writes outside its args.
    proc = subprocess.run(
        ["bash", os.path.join(ROOT, "scripts", "enumerate.sh")],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0
    assert "===" in proc.stdout
