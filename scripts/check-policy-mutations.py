#!/usr/bin/env python3
"""Verify that focused policy tests reject representative source mutations."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MUTATIONS = (
    (
        "duration upper bound",
        "src/lib.rs",
        "cfg.window_secs > MAX_WINDOW_SECS",
        "false",
        "window_and_dms_upper_bounds_rejected",
    ),
    (
        "recipient allowlist",
        "src/engine.rs",
        "(!cfg.allow_any_recipient\n                            && !contains_addr(&cfg.recipients, &to))",
        "false",
        "recipient_allowlist_enforced_and_escaped",
    ),
    (
        "policy pause",
        "src/engine.rs",
        "} else if cfg.paused {",
        "} else if false {",
        "paused_policy_blocks_host_routed_transfer_without_spending_window",
    ),
)


def replace_once(source: str, original: str, replacement: str, label: str) -> str:
    count = source.count(original)
    if count != 1:
        raise RuntimeError(f"{label}: expected one mutation target, found {count}")
    return source.replace(original, replacement, 1)


def run_mutation(
    repo: Path,
    label: str,
    target: str,
    original: str,
    replacement: str,
    test: str,
) -> bool:
    source_path = repo / target
    source = source_path.read_text(encoding="utf-8")
    source_path.write_text(
        replace_once(source, original, replacement, label),
        encoding="utf-8",
    )
    try:
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(repo.parent / "target")
        result = subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                str(repo / "Cargo.toml"),
                "--lib",
                test,
            ],
            cwd=repo,
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )
        output = result.stdout + result.stderr
        test_failed = any(
            test in line and "FAILED" in line
            for line in output.splitlines()
        )
        if result.returncode != 0 and test_failed:
            print(f"KILLED: {label} by {test}")
            return True
        if result.returncode == 0:
            print(f"SURVIVED: {label} (expected {test} to fail)")
            return False
        print(f"ERROR: {label} did not reach a normal failing test result")
        print(output[-4000:], file=sys.stderr)
        raise RuntimeError(f"{label}: mutation test command failed unexpectedly")
    finally:
        source_path.write_text(source, encoding="utf-8")


def main() -> int:
    killed = 0
    with tempfile.TemporaryDirectory(prefix="policy-mutations-") as temporary:
        repo = Path(temporary) / "repo"
        shutil.copytree(
            ROOT,
            repo,
            ignore=shutil.ignore_patterns(".git", "target"),
        )
        for mutation in MUTATIONS:
            if run_mutation(repo, *mutation):
                killed += 1

    survived = len(MUTATIONS) - killed
    print(f"Mutation summary: {killed} killed, {survived} survived")
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
