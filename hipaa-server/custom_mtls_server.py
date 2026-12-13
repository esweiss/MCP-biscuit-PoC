#!/usr/bin/env python3
"""
Custom mTLS Server for HIPAA MCP Server (port 9443).
Enforces mutual TLS client authentication and Biscuit data-taint protection.
"""

import asyncio
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict

# Allow running directly as `python hipaa-server/custom_mtls_server.py`
sys.path.append(str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))

from config import mcp
from server.mtls_base import BaseMTLSHTTPServer
from tools.regulations import register_regulations_tools

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


class HIPAAMTLSServer(BaseMTLSHTTPServer):
    """HIPAA regulations MCP server with mTLS and Biscuit data-taint enforcement."""

    def __init__(self, host: str = "0.0.0.0", port: int = 9443, cert_dir: str = "certs"):
        super().__init__(
            host=host,
            port=port,
            cert_dir=cert_dir,
            server_identity="hipaa-mcp-server",
            mcp_instance=mcp,
        )

    def setup_mcp_server(self) -> None:
        """Register HIPAA MCP tools."""
        try:
            logger.info("🔧 Registering HIPAA MCP tools")
            register_regulations_tools()
            logger.info("✅ HIPAA MCP server components registered")
        except Exception as e:
            logger.error(f"❌ Failed to setup HIPAA MCP server: {e}")

    async def route_request(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: bytes,
        client_identity: str,
    ) -> None:
        """Route HTTP requests with fail-closed Biscuit data-taint protection."""
        auth_header = headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            biscuit_token = auth_header[7:]

            if not self.biscuit_parser:
                logger.error("❌ Biscuit token provided but BISCUIT_PUBLIC_KEY is not configured")
                await self.send_error_response(
                    writer,
                    503,
                    "Service Unavailable",
                    {"error": "Biscuit token validation not configured", "status": "validation_unavailable"},
                )
                return

            try:
                taint_check = self.biscuit_parser.check_sensitive_data(biscuit_token)

                if taint_check.get("status") != "check_complete":
                    error_detail = taint_check.get("error", "Invalid Biscuit token")
                    logger.warning(f"❌ Biscuit token validation failed: {error_detail}")
                    await self.send_error_response(
                        writer,
                        401,
                        "Unauthorized",
                        {
                            "error": "Biscuit token validation failed",
                            "details": error_detail,
                            "status": "validation_failed",
                        },
                    )
                    return

                if taint_check.get("is_tainted"):
                    logger.warning("🚫 Token rejected: contains sensitive_data fact (data taint protection)")
                    await self.send_error_response(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "error": "Token has been tainted with sensitive data",
                            "details": "Cannot access internet-accessible tools to prevent data exfiltration",
                            "status": "forbidden",
                            "tainted": True,
                        },
                    )
                    return

                logger.info("✅ Token validated: no sensitive_data fact present")
            except Exception as e:
                logger.error(f"❌ Biscuit token validation failed: {e}")
                await self.send_error_response(
                    writer,
                    401,
                    "Unauthorized",
                    {
                        "error": "Biscuit token validation failed",
                        "details": str(e),
                        "status": "validation_failed",
                    },
                )
                return

        if path in ("/health", "/"):
            await self.send_json_response(
                writer,
                200,
                "OK",
                {
                    "status": "healthy",
                    "server": "HIPAA MCP Server with mTLS",
                    "client_identity": client_identity,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                },
            )
        elif path == "/sse":
            await self.forward_to_fastmcp(writer, method, path, headers, body, client_identity, streaming=True)
        elif path.startswith("/messages/"):
            await self.forward_to_fastmcp(
                writer, method, path, headers, body, client_identity, streaming=False, timeout=10.0
            )
        else:
            await self.send_error_response(
                writer, 404, "Not Found", {"error": "Endpoint not found", "path": path}
            )


async def main() -> None:
    """Main entry point for HIPAA mTLS server."""
    server = HIPAAMTLSServer(host="0.0.0.0", port=9443, cert_dir="certs")
    await server.start()


if __name__ == "__main__":
    asyncio.run(main())
