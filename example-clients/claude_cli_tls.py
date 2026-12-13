#!/usr/bin/env python
# example-clients/claude_cli_tls.py - mTLS wrapper around claude_cli.py
"""mTLS-enabled Text-to-SQL MCP client (delegates to claude_cli.py)."""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from claude_cli import run_cli

if __name__ == "__main__":
    asyncio.run(run_cli(default_use_tls=True))
