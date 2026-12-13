"""Integration tests verifying PostgreSQL RLS pool isolation and read-only enforcement."""

import asyncio
import os

import asyncpg
import dotenv
import pytest

from server.config import global_db, mcp
from server.resources.schema import load_sql_file
from server.tools.query import authenticate_token, execute_query
from server.tools.viz import get_query_metadata
from utilities.biscuit_generator import BiscuitGenerator

dotenv.load_dotenv(".env")


@pytest.mark.integration
def test_rls_pool_isolation_and_readonly():
    db_url = os.getenv("DATABASE_URL")
    erin_token = os.getenv("BISCUIT_TOKEN")
    priv = os.getenv("BISCUIT_PRIVATE_KEY")
    pub = os.getenv("BISCUIT_PUBLIC_KEY")
    if not all([db_url, erin_token, priv, pub]):
        pytest.skip("DATABASE_URL / BISCUIT_* not configured in .env")

    async def _run():
        mcp.state = {"db": global_db}
        conn_id = global_db.register_connection(db_url)
        # Force single-connection pool so back-to-back queries reuse the same connection
        global_db._pools[conn_id] = await asyncpg.create_pool(
            global_db.get_connection_string(conn_id),
            min_size=1,
            max_size=1,
            server_settings={"default_transaction_read_only": "true"},
        )
        try:
            # 1. Authorized patient sees only their own rows
            erin_facts = authenticate_token(erin_token)
            rows_erin = await execute_query(
                'SELECT "Patient Name" FROM health_records', conn_id, facts=erin_facts
            )
            assert len(rows_erin) > 0
            assert all(r["Patient Name"] == "Erin oRTEga" for r in rows_erin)

            # 2. Invalid/wrong-key token immediately reusing same pooled connection sees 0 rows
            wrong_key_tok = BiscuitGenerator().create_custom_token(['patient_name("DAvID AndErSON")'])
            rows_bad = await execute_query(
                'SELECT "Patient Name" FROM health_records',
                conn_id,
                facts=authenticate_token(wrong_key_tok),
            )
            assert rows_bad == []

            # 3. Valid different-patient token asking for Erin sees 0 rows
            david_tok = BiscuitGenerator(priv).create_custom_token(['patient_name("DAvID AndErSON")'])
            rows_cross = await execute_query(
                "SELECT \"Patient Name\" FROM health_records WHERE \"Patient Name\" = 'Erin oRTEga'",
                conn_id,
                facts=authenticate_token(david_tok),
            )
            assert rows_cross == []

            # 4. Schema discovery with facts=None still works for generate_sql
            schema_rows = await execute_query(load_sql_file("get_database.sql"), conn_id)
            assert len(schema_rows) > 0 and "db_structure" in schema_rows[0]

            # 5. Read-only transaction blocks writes
            with pytest.raises(Exception, match="read-only"):
                await execute_query("CREATE TEMP TABLE rls_write_check (x int)", conn_id, facts=erin_facts)

            # 6. viz metadata safely quotes spaced column identifiers
            meta = await get_query_metadata(conn_id, 'SELECT "Patient Name", "Age" FROM health_records')
            assert '"Patient Name"' in meta
        finally:
            await global_db.close()

    asyncio.run(_run())
