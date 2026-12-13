#!/usr/bin/env python
# example-clients/claude_cli.py
"""Text-to-SQL MCP client using Anthropic Claude (supports plain HTTP and mTLS)."""

import argparse
import asyncio
import codecs
import json
import os
import ssl
import sys
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import anthropic
import dotenv
import httpx
from mcp import ClientSession
from mcp.client.sse import sse_client
from tabulate import tabulate

# Ensure sibling imports work when invoked as `python example-clients/claude_cli.py`
sys.path.insert(0, str(Path(__file__).parent))
from client_tls import ClientTLS

dotenv.load_dotenv()

DEFAULT_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-3-7-sonnet-20250219")


def clean_sql_query(sql_query: str) -> str:
    """Clean a SQL query by unescaping sequences and ensuring a trailing semicolon."""
    result = codecs.decode(sql_query, "unicode_escape").strip()
    if not result.endswith(";"):
        result += ";"
    return result


def parse_pg_query_response(content_items: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Extract row list and optional attenuated token from pg_query MCP tool response."""
    rows: List[Dict[str, Any]] = []
    attenuated_token: Optional[str] = None

    for item in content_items or []:
        text = getattr(item, "text", None)
        if not text:
            continue
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            print(f"Warning: Could not parse result: {text}")
            continue

        if isinstance(parsed, dict) and "data" in parsed:
            data = parsed.get("data") or []
            if isinstance(data, list):
                rows.extend(data)
            else:
                rows.append(data)
            if parsed.get("token"):
                attenuated_token = parsed["token"]
        elif isinstance(parsed, list):
            rows.extend(parsed)
        else:
            rows.append(parsed)

    return rows, attenuated_token


async def generate_sql_with_anthropic(
    user_query: str, conn_id: str, session: ClientSession, api_key: str, model: str = DEFAULT_MODEL
) -> Dict[str, Any]:
    """Generate SQL using Claude with the server's generate_sql prompt."""
    try:
        prompt_response = await session.get_prompt(
            "generate_sql", {"conn_id": conn_id, "nl_query": user_query}
        )
        if not hasattr(prompt_response, "messages") or not prompt_response.messages:
            return {"success": False, "error": "Invalid prompt response from server"}

        messages = [
            {
                "role": msg.role,
                "content": msg.content.text if hasattr(msg.content, "text") else str(msg.content),
            }
            for msg in prompt_response.messages
        ]

        client = anthropic.Anthropic(api_key=api_key)
        response = client.messages.create(model=model, max_tokens=1024, messages=messages)
        response_text = response.content[0].text

        sql_query = None
        if "```sql" in response_text and "```" in response_text.split("```sql", 1)[1]:
            sql_start = response_text.find("```sql") + 6
            remaining_text = response_text[sql_start:]
            sql_end = remaining_text.find("```")
            if sql_end > 0:
                sql_query = remaining_text[:sql_end].strip()

        if not sql_query and ("SELECT" in response_text or "WITH" in response_text):
            for keyword in ("WITH", "SELECT", "CREATE", "INSERT", "UPDATE", "DELETE"):
                if keyword in response_text:
                    sql_query = response_text[response_text.find(keyword) :].strip()
                    for end_marker in ("\n\n", "```"):
                        if end_marker in sql_query:
                            sql_query = sql_query[: sql_query.find(end_marker)].strip()
                    break

        if not sql_query:
            return {
                "success": False,
                "error": "Could not extract SQL from Claude's response",
                "response": response_text,
            }

        return {"success": True, "sql": sql_query, "explanation": "SQL generated using Claude"}
    except Exception as e:
        print(f"Error calling Anthropic API: {e}")
        print(traceback.format_exc())
        return {"success": False, "error": f"Error: {str(e)}"}


def _make_mtls_client_factory(cert_dir: str = "certs", client_name: str = "claude-client"):
    """Build an httpx_client_factory configured with mTLS client certs from ClientTLS."""
    client_tls = ClientTLS(cert_dir=cert_dir, client_name=client_name)
    ca_cert = str(client_tls.cert_dir / "ca-cert.pem")
    client_cert = str(client_tls.cert_dir / f"{client_tls.client_name}-cert.pem")
    client_key = str(client_tls.cert_dir / f"{client_tls.client_name}-key.pem")

    def create_mtls_http_client(headers=None, timeout=None, auth=None):
        ssl_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_cert)
        ssl_context.load_cert_chain(client_cert, client_key)
        return httpx.AsyncClient(
            verify=ssl_context,
            headers=headers,
            timeout=timeout or httpx.Timeout(30.0),
            auth=auth,
            follow_redirects=True,
        )

    return create_mtls_http_client


async def run_cli(default_use_tls: bool = False) -> None:
    """Parse arguments and run the Claude text-to-SQL MCP workflow."""
    parser = argparse.ArgumentParser(description="Text-to-SQL MCP client with Claude and Biscuit auth")
    parser.add_argument("query", help="Natural language query")
    parser.add_argument("--tls", action="store_true", default=default_use_tls, help="Use mTLS transport")
    parser.add_argument("--url", help="Override MCP server SSE URL")
    parser.add_argument("--cert-dir", default="certs", help="Certificate directory for mTLS")
    parser.add_argument("--client-name", default="claude-client", help="Client cert CN for mTLS")
    args = parser.parse_args()

    anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
    db_url = os.getenv("DATABASE_URL")
    biscuit_token = os.getenv("BISCUIT_TOKEN")
    default_url = "https://localhost:8443/sse" if args.tls else "http://localhost:8000/sse"
    pg_mcp_url = args.url or os.getenv("PG_MCP_URL", default_url)
    use_tls = args.tls or pg_mcp_url.startswith("https://")

    if not db_url:
        print("ERROR: DATABASE_URL environment variable is not set.")
        sys.exit(1)
    if not anthropic_api_key:
        print("ERROR: ANTHROPIC_API_KEY environment variable is not set.")
        sys.exit(1)

    print(f"Processing query: {args.query}")

    try:
        sse_kwargs: Dict[str, Any] = {"url": pg_mcp_url}
        if use_tls:
            print(f"Connecting to MCP server at {pg_mcp_url} with mTLS...")
            sse_kwargs["httpx_client_factory"] = _make_mtls_client_factory(args.cert_dir, args.client_name)
        else:
            print(f"Connecting to MCP server at {pg_mcp_url}...")

        async with sse_client(**sse_kwargs) as streams:
            async with ClientSession(*streams) as session:
                await session.initialize()
                print("Connection initialized!")

                connect_result = await session.call_tool("connect", {"connection_string": db_url})
                if not getattr(connect_result, "content", None) or not hasattr(connect_result.content[0], "text"):
                    print("Error: Connection response missing text content")
                    sys.exit(1)
                conn_id = json.loads(connect_result.content[0].text).get("conn_id")
                print(f"Connection registered with ID: {conn_id}")

                try:
                    print("Generating SQL query with Claude...")
                    response_data = await generate_sql_with_anthropic(
                        args.query, conn_id, session, anthropic_api_key
                    )
                    if not response_data["success"]:
                        print(f"Error: {response_data.get('error', 'Unknown error')}")
                        if "response" in response_data:
                            print(f"Claude response: {response_data['response']}")
                        sys.exit(1)

                    sql_query = clean_sql_query(response_data["sql"])
                    print(f"\nCleaned SQL query:\n------------------\n{sql_query}\n------------------\n")

                    print("Executing SQL query...")
                    result = await session.call_tool(
                        "pg_query",
                        {"biscuit_token": biscuit_token, "query": sql_query, "conn_id": conn_id},
                    )
                    rows, new_token = parse_pg_query_response(getattr(result, "content", None))

                    print("\nQuery Results:\n==============")
                    if rows:
                        print(tabulate(rows, headers="keys", tablefmt="pretty", numalign="right", stralign="left"))
                        print(f"\nTotal rows: {len(rows)}")
                    else:
                        print("Query executed successfully but returned no results.")

                    if new_token and new_token != biscuit_token:
                        print("🔒 Token automatically attenuated with sensitive_data(1) taint.")
                finally:
                    print("Disconnecting from database...")
                    try:
                        await session.call_tool("disconnect", {"conn_id": conn_id})
                        print("Successfully disconnected.")
                    except Exception as e:
                        print(f"Error during disconnect: {e}")

    except Exception as e:
        print(f"Error: {type(e).__name__}: {e}")
        print(traceback.format_exc())
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(run_cli(default_use_tls=False))
