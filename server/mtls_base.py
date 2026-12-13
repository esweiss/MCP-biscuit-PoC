"""Shared asyncio mTLS HTTP server base with FastMCP ASGI integration."""

import asyncio
import json
import logging
import os
import ssl
import traceback
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from biscuit_parser_module import BiscuitParser
from server.tls_config import TLSConfig

logger = logging.getLogger(__name__)


class BaseMTLSHTTPServer:
    """Base mTLS HTTP/1.1 server with client certificate verification and FastMCP SSE bridge."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8443,
        cert_dir: str = "certs",
        server_identity: str = "mcp-server",
        mcp_instance: Any = None,
        server_cert_name: str = "server-cert.pem",
        server_key_name: str = "server-key.pem",
    ):
        self.host = host
        self.port = port
        self.cert_dir = Path(cert_dir)
        self.server_identity = server_identity
        self.server_cert_name = server_cert_name
        self.server_key_name = server_key_name
        self.tls_config = TLSConfig(cert_dir)
        self.mcp_instance = mcp_instance
        self._sse_app: Any = None
        self.server: Optional[asyncio.AbstractServer] = None

        public_key = os.getenv("BISCUIT_PUBLIC_KEY")
        if public_key:
            self.biscuit_parser: Optional[BiscuitParser] = BiscuitParser(public_key)
            logger.info("🔐 Biscuit token validation enabled")
        else:
            self.biscuit_parser = None
            logger.warning("⚠️  BISCUIT_PUBLIC_KEY not found - Biscuit validation disabled")

        self.setup_mcp_server()

    def setup_mcp_server(self) -> None:
        """Register MCP resources, tools, and prompts in subclasses."""

    def get_sse_app(self):
        """Return a cached FastMCP SSE ASGI app instance."""
        if self._sse_app is None:
            if self.mcp_instance is None:
                raise RuntimeError("No FastMCP instance configured on mTLS server")
            self._sse_app = self.mcp_instance.sse_app()
        return self._sse_app

    def create_ssl_context(self) -> ssl.SSLContext:
        """Create SSL context with client certificate verification."""
        return self.tls_config.create_ssl_context(
            require_client_cert=True,
            server_cert_name=self.server_cert_name,
            server_key_name=self.server_key_name,
        )

    async def _read_http_request(
        self, reader: asyncio.StreamReader
    ) -> Optional[Tuple[str, str, Dict[str, str], bytes]]:
        """Read HTTP/1.1 request line, headers, and exact Content-Length body."""
        header_bytes = b""
        while b"\r\n\r\n" not in header_bytes:
            chunk = await reader.read(4096)
            if not chunk:
                return None
            header_bytes += chunk
            if len(header_bytes) > 65536:
                raise ValueError("HTTP headers exceed maximum size")

        head, _, initial_body = header_bytes.partition(b"\r\n\r\n")
        lines = head.decode("utf-8", errors="replace").split("\r\n")
        if not lines:
            return None

        parts = lines[0].strip().split()
        if len(parts) < 3:
            raise ValueError("Invalid HTTP request line")
        method, path = parts[0], parts[1]

        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()

        content_length = int(headers.get("content-length", "0") or "0")
        body = initial_body
        if content_length > len(body):
            body += await reader.readexactly(content_length - len(body))
        elif content_length > 0:
            body = body[:content_length]

        return method, path, headers, body

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Authenticate client certificate via mTLS and dispatch HTTP request."""
        client_addr = writer.get_extra_info("peername")
        logger.info(f"New connection from {client_addr}")

        try:
            ssl_object = writer.get_extra_info("ssl_object")
            if not ssl_object:
                logger.error("❌ No SSL object found in transport")
                await self.send_error_response(
                    writer, 500, "Internal Server Error", {"error": "SSL information not available"}
                )
                return

            client_cert_der = ssl_object.getpeercert(binary_form=True)
            if not client_cert_der:
                logger.warning("❌ No client certificate provided")
                await self.send_error_response(
                    writer, 401, "Unauthorized", {"error": "Client certificate required"}
                )
                return

            client_identity = self.tls_config.get_client_identity(client_cert_der)
            if not self.tls_config.verify_client_certificate(client_cert_der) or not client_identity:
                logger.warning(f"❌ Unauthorized client attempted connection: {client_identity}")
                await self.send_error_response(
                    writer,
                    403,
                    "Forbidden",
                    {"error": "Client certificate not authorized", "client_identity": client_identity},
                )
                return

            logger.info(f"✅ Authorized client connected: {client_identity}")

            try:
                parsed = await self._read_http_request(reader)
            except (ValueError, asyncio.IncompleteReadError) as e:
                await self.send_error_response(writer, 400, "Bad Request", {"error": str(e)})
                return

            if not parsed:
                return

            method, path, headers, body = parsed
            logger.info(f"📝 {method} {path} from authorized client '{client_identity}'")
            await self.route_request(writer, method, path, headers, body, client_identity)

        except Exception as e:
            logger.error(f"❌ Error handling client {client_addr}: {e}")
            logger.error(traceback.format_exc())
            try:
                await self.send_error_response(
                    writer, 500, "Internal Server Error", {"error": "Internal server error"}
                )
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def route_request(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: bytes,
        client_identity: str,
    ) -> None:
        """Dispatch an authenticated request. Must be implemented by subclasses."""
        raise NotImplementedError

    async def forward_to_fastmcp(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: bytes,
        client_identity: str,
        streaming: bool = False,
        timeout: float = 30.0,
    ) -> None:
        """Forward an HTTP request to the cached FastMCP ASGI SSE application."""
        response_started = False
        try:
            raw_path, _, query_str = path.partition("?")
            scope = {
                "type": "http",
                "http_version": "1.1",
                "method": method,
                "scheme": "https",
                "path": raw_path,
                "raw_path": raw_path.encode(),
                "query_string": query_str.encode(),
                "root_path": "",
                "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
                "server": ("localhost", self.port),
                "client": ("127.0.0.1", 0),
                "asgi": {"version": "3.0", "spec_version": "2.1"},
                "mcp_client_identity": client_identity,
            }

            receive_queue: asyncio.Queue = asyncio.Queue()
            send_queue: asyncio.Queue = asyncio.Queue()
            await receive_queue.put({"type": "http.request", "body": body, "more_body": False})

            async def asgi_receive():
                return await receive_queue.get()

            async def asgi_send(message):
                await send_queue.put(message)

            sse_app = self.get_sse_app()

            async def run_asgi_app():
                try:
                    await sse_app(scope, asgi_receive, asgi_send)
                except Exception as e:
                    logger.error(f"❌ ASGI app error: {e}")
                    logger.error(traceback.format_exc())

            asgi_task = asyncio.create_task(run_asgi_app())
            buffered_body = b""

            try:
                while True:
                    try:
                        message = await asyncio.wait_for(send_queue.get(), timeout=timeout)
                    except asyncio.TimeoutError:
                        logger.warning(f"⏰ FastMCP ASGI timeout for {client_identity}")
                        break

                    if message["type"] == "http.response.start":
                        status = message["status"]
                        headers_list = message.get("headers", [])
                        response_headers = f"HTTP/1.1 {status} OK\r\n"
                        for header_name, header_value in headers_list:
                            response_headers += f"{header_name.decode()}: {header_value.decode()}\r\n"
                        if not streaming:
                            response_headers += "Connection: close\r\n"
                        response_headers += "\r\n"

                        writer.write(response_headers.encode())
                        await writer.drain()
                        response_started = True

                    elif message["type"] == "http.response.body":
                        chunk = message.get("body", b"")
                        if streaming:
                            if chunk:
                                writer.write(chunk)
                                await writer.drain()
                        else:
                            buffered_body += chunk

                        if not message.get("more_body", True):
                            if not streaming and buffered_body:
                                writer.write(buffered_body)
                                await writer.drain()
                            break
            finally:
                if not asgi_task.done():
                    asgi_task.cancel()

        except Exception as e:
            logger.error(f"❌ FastMCP ASGI handling failed for {client_identity}: {e}")
            logger.error(traceback.format_exc())
            if not response_started:
                try:
                    await self.send_error_response(
                        writer, 500, "Internal Server Error", {"error": "FastMCP request failed"}
                    )
                except Exception:
                    pass

    async def send_json_response(
        self, writer: asyncio.StreamWriter, status_code: int, status_text: str, data: Dict[str, Any]
    ) -> None:
        """Send JSON HTTP/1.1 response with explicit Connection: close."""
        json_bytes = json.dumps(data, indent=2).encode("utf-8")
        headers = (
            f"HTTP/1.1 {status_code} {status_text}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(json_bytes)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("utf-8")
        writer.write(headers + json_bytes)
        await writer.drain()

    async def send_error_response(
        self, writer: asyncio.StreamWriter, status_code: int, status_text: str, error_data: Dict[str, Any]
    ) -> None:
        """Send JSON error response."""
        await self.send_json_response(writer, status_code, status_text, error_data)

    async def start(self) -> None:
        """Start the mTLS HTTP server."""
        ssl_context = self.create_ssl_context()
        self.server = await asyncio.start_server(
            self.handle_client, self.host, self.port, ssl=ssl_context
        )
        addr = self.server.sockets[0].getsockname()
        logger.info(f"🔒 {self.__class__.__name__} running on https://{addr[0]}:{addr[1]}")
        logger.info(f"📋 Authorized clients: {self.tls_config.authorized_clients}")

        async with self.server:
            await self.server.serve_forever()

    async def stop(self) -> None:
        """Stop the server."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            logger.info(f"🛑 {self.__class__.__name__} stopped")
