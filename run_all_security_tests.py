#!/usr/bin/env python3
"""
Security Test Runner

Runs the automated pytest security test suite with strict 100% pass criteria.
Pass --integration to also run live PostgreSQL RLS / mTLS checks when configured.
"""

import argparse
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP-Biscuit security tests")
    parser.add_argument(
        "--integration",
        action="store_true",
        help="Also run live integration checks (requires PostgreSQL & .env)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose pytest output")
    args = parser.parse_args()

    project_root = Path(__file__).parent
    cmd = [sys.executable, "-m", "pytest", "tests"]
    if args.verbose:
        cmd.append("-v")
    if not args.integration:
        cmd.extend(["-m", "not integration"])

    result = subprocess.run(cmd, cwd=project_root)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
