#!/usr/bin/env python3
"""
Custom asyncio HTTP server with mTLS client certificate and Biscuit token validation.
"""

import asyncio
import logging
import sys
import traceback
from pathlib import Path
from typing import Any, Dict

# Allow running directly as `python server/custom_mtls_server.py`
sys.path.append(str(Path(__file__).parent.parent))

from server.config import mcp
from server.mtls_base import BaseMTLSHTTPServer
from server.prompts.data_visualization import register_data_visualization_prompts
from server.prompts.natural_language import register_natural_language_prompts
from server.resources.data import register_data_resources
from server.resources.extensions import register_extension_resources
from server.resources.schema import register_schema_resources
from server.tools.connection import register_connection_tools
from server.tools.query import register_query_tools
from server.tools.viz import register_viz_tools

logger = logging.getLogger(__name__)


class MTLSHTTPServer(BaseMTLSHTTPServer):
    """Database MCP server with mTLS client certificate and Biscuit attestation validation."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8443,
        cert_dir: str = "certs",
        server_type: str = "database",
        mcp_instance: Any = None,
    ):
        self.server_type = server_type
        super().__init__(
            host=host,
            port=port,
            cert_dir=cert_dir,
            server_identity=f"{server_type}-mcp-server",
            mcp_instance=mcp_instance or mcp,
        )

    def setup_mcp_server(self) -> None:
        """Register database MCP resources, tools, and prompts."""
        try:
            logger.info("🔧 Registering MCP resources and tools")
            register_schema_resources()
            register_extension_resources()
            register_data_resources()
            register_connection_tools()
            register_query_tools()
            register_viz_tools()
            register_natural_language_prompts()
            register_data_visualization_prompts()
            logger.info("✅ MCP server components registered")
        except Exception as e:
            logger.error(f"❌ Failed to setup MCP server: {e}")

    def validate_biscuit_token(self, token: str, client_identity: str) -> Dict[str, Any]:
        """Validate Biscuit token with mTLS attestation."""
        if not self.biscuit_parser:
            return {"valid": False, "error": "Biscuit validation not initialized"}

        try:
            validation_result = self.biscuit_parser.validate_mtls_attestation(
                token, client_identity, self.server_identity
            )
            if not validation_result.get("mtls_validation", False):
                return {
                    "valid": False,
                    "error": "mTLS attestation validation failed",
                    "details": validation_result.get("validation_details", {}),
                }

            facts_result = self.biscuit_parser.verify_and_extract_facts(token)
            if facts_result.get("status") != "verified_with_facts":
                return {
                    "valid": False,
                    "error": "Token verification failed",
                    "details": facts_result,
                }

            users = facts_result.get("facts", {}).get("users", [])
            primary_user = None
            if users:
                first_user = users[0]
                if hasattr(first_user, "terms") and first_user.terms:
                    primary_user = first_user.terms[0]
                elif isinstance(first_user, dict):
                    primary_user = first_user.get("u")

            return {
                "valid": True,
                "client_identity": client_identity,
                "server_identity": self.server_identity,
                "primary_user": primary_user,
                "validation_details": validation_result.get("validation_details", {}),
                "token_facts": facts_result.get("facts", {}),
            }
        except Exception as e:
            logger.error(f"❌ Biscuit token validation error: {e}")
            return {"valid": False, "error": f"Validation exception: {str(e)}"}

    async def route_request(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: bytes,
        client_identity: str,
    ) -> None:
        """Route HTTP requests with optional Biscuit Bearer token validation."""
        biscuit_validation = None
        auth_header = headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            biscuit_token = auth_header[7:]
            biscuit_validation = self.validate_biscuit_token(biscuit_token, client_identity)
            if not biscuit_validation.get("valid", False):
                logger.warning(f"❌ Biscuit token validation failed: {biscuit_validation.get('error')}")
                await self.send_error_response(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "error": "Biscuit token validation failed",
                        "details": biscuit_validation.get("error"),
                        "validation_details": biscuit_validation.get("details", {}),
                    },
                )
                return
            logger.info(f"✅ Biscuit token valid for user: {biscuit_validation.get('primary_user')}")

        if path == "/":
            response_data: Dict[str, Any] = {
                "message": "mTLS authentication successful",
                "client_identity": client_identity,
                "server": "Custom mTLS HTTP Server",
                "status": "authorized",
            }
            if biscuit_validation:
                response_data["biscuit_validation"] = {
                    "valid": biscuit_validation.get("valid"),
                    "primary_user": biscuit_validation.get("primary_user"),
                    "client_identity_verified": biscuit_validation.get("client_identity") == client_identity,
                    "server_identity_verified": biscuit_validation.get("server_identity") == self.server_identity,
                }
                response_data["message"] = "mTLS + Biscuit dual authentication successful"
            await self.send_json_response(writer, 200, "OK", response_data)

        elif path == "/health":
            await self.send_json_response(
                writer,
                200,
                "OK",
                {"status": "healthy", "client_identity": client_identity, "mtls": "enabled"},
            )

        elif path == "/sse":
            await self.forward_to_fastmcp(writer, method, path, headers, body, client_identity, streaming=True)

        elif path.startswith("/messages/"):
            await self.forward_to_fastmcp(
                writer, method, path, headers, body, client_identity, streaming=False, timeout=10.0
            )

        elif path.startswith("/mcp"):
            await self.send_json_response(
                writer,
                200,
                "OK",
                {
                    "message": "MCP endpoint access authorized",
                    "client_identity": client_identity,
                    "path": path,
                },
            )

        else:
            await self.send_error_response(
                writer, 404, "Not Found", {"error": "Endpoint not found", "path": path}
            )


async def main() -> None:
    """Main server entry point."""
    from server.logging_config import configure_logging

    configure_logging(level="INFO")
    server = MTLSHTTPServer()
    try:
        await server.start()
    except KeyboardInterrupt:
        logger.info("🛑 Shutting down server...")
        await server.stop()
    except Exception as e:
        logger.error(f"❌ Server error: {e}")
        logger.error(traceback.format_exc())


if __name__ == "__main__":
    asyncio.run(main())
