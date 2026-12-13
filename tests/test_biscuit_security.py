"""Unit tests for Biscuit security, HIPAA taint enforcement, client parsing, and TLS config."""

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from biscuit_parser_module import BiscuitParser
from server.tls_config import TLSConfig
from server.tools.viz import pg_type_to_logical, quote_pg_ident
from utilities.biscuit_generator import BiscuitGenerator

PROJECT_ROOT = Path(__file__).parent.parent


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, PROJECT_ROOT / rel_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def keypair():
    gen = BiscuitGenerator()
    return gen, BiscuitParser(gen.get_public_key())


def test_datalog_injection_blocked_in_generator_and_authorizer(keypair):
    gen, parser = keypair
    evil_user = 'alice"); allow("evil", "all", "write"); // '
    token = gen.create_basic_token(evil_user, "medical", "read")

    # Literal user matches safely
    ok = parser.authorize_token(token, evil_user, "medical", "read")
    assert ok["status"] == "authorization_complete"
    assert ok["authorized"] is True

    # Injected rule must NOT grant access
    denied = parser.authorize_token(token, "evil", "all", "write")
    assert denied.get("authorized") is not True


def test_add_mtls_attestation_preserves_patient_name_and_validates(keypair):
    gen, parser = keypair
    base = gen.create_custom_token(['user("alice")', 'patient_name("Erin oRTEga")'])
    enhanced = gen.add_mtls_attestation_block(base, "claude-client", "database-mcp-server")

    facts_res = parser.verify_and_extract_facts(enhanced)
    assert facts_res["status"] == "verified_with_facts"
    pnames = [f.terms[0] for f in facts_res["facts"]["patient_names"]]
    assert pnames == ["Erin oRTEga"]

    mtls_ok = parser.validate_mtls_attestation(enhanced, "claude-client", "database-mcp-server")
    assert mtls_ok["mtls_validation"] is True
    assert mtls_ok["primary_user"] == "alice"

    mtls_wrong_client = parser.validate_mtls_attestation(enhanced, "wrong-client", "database-mcp-server")
    assert mtls_wrong_client["mtls_validation"] is False

    mtls_wrong_aud = parser.validate_mtls_attestation(enhanced, "claude-client", "wrong-server")
    assert mtls_wrong_aud["mtls_validation"] is False


def test_taint_attenuation_and_predicate_boundary_matching(keypair):
    gen, parser = keypair
    clean = gen.create_custom_token(['patient_name("Erin oRTEga")'])
    assert parser.check_sensitive_data(clean)["is_tainted"] is False

    att = parser.attenuate_with_sensitive_data(clean)
    assert att["status"] == "attenuated"
    assert att["original_block_count"] == 1
    assert att["attenuated_block_count"] == 2

    taint_res = parser.check_sensitive_data(att["attenuated_token"])
    assert taint_res["status"] == "check_complete"
    assert taint_res["is_tainted"] is True
    assert taint_res["found_in_block"] == 1

    # Similar predicate names or strings must not trigger false positives
    tricky = gen.create_custom_token(['not_sensitive_data(1)', 'note("sensitive_data(1)")'])
    tricky_res = parser.check_sensitive_data(tricky)
    assert tricky_res["status"] == "check_complete"
    assert tricky_res["is_tainted"] is False

    # Tampered token must fail closed with check_error
    tampered = clean[:-1] + ("X" if clean[-1] != "X" else "Y")
    tampered_res = parser.check_sensitive_data(tampered)
    assert tampered_res["status"] == "check_error"
    assert tampered_res["is_tainted"] is False


def test_format_token_facts(keypair):
    gen, parser = keypair
    tok = gen.create_custom_token(['patient_name("Erin oRTEga")', 'user("alice")'])
    formatted = parser.format_token_facts(tok)
    assert 'patient_name("Erin oRTEga")' in formatted
    assert 'user("alice")' in formatted


def test_hipaa_authenticate_token_fails_closed(keypair, monkeypatch):
    gen, parser = keypair
    monkeypatch.setenv("BISCUIT_PUBLIC_KEY", gen.get_public_key())

    hipaa_dir = str(PROJECT_ROOT / "hipaa-server")
    if hipaa_dir not in sys.path:
        sys.path.insert(0, hipaa_dir)
    from tools.regulations import authenticate_token as hipaa_auth

    clean = gen.create_custom_token(['patient_name("Erin oRTEga")'])
    tainted = parser.attenuate_with_sensitive_data(clean)["attenuated_token"]
    tampered = clean[:-1] + ("X" if clean[-1] != "X" else "Y")
    wrong_key = BiscuitGenerator().create_custom_token(['patient_name("Erin oRTEga")'])

    assert hipaa_auth(clean)["authenticated"] is True
    assert hipaa_auth(tainted)["authenticated"] is False
    assert hipaa_auth(tainted)["status"] == "tainted_token"
    assert hipaa_auth(tampered)["authenticated"] is False
    assert hipaa_auth(wrong_key)["authenticated"] is False
    assert hipaa_auth(None)["authenticated"] is False


def test_claude_cli_response_parsing():
    claude_cli = _load_module("claude_cli_test", "example-clients/claude_cli.py")

    assert claude_cli.clean_sql_query("SELECT 1") == "SELECT 1;"

    # New pg_query dict format with attenuated token
    item_dict = SimpleNamespace(
        text=json.dumps({"data": [{"Patient Name": "Erin oRTEga"}], "token": "tainted_tok"})
    )
    rows, tok = claude_cli.parse_pg_query_response([item_dict])
    assert rows == [{"Patient Name": "Erin oRTEga"}]
    assert tok == "tainted_tok"

    # Legacy bare-list format still supported
    item_list = SimpleNamespace(text=json.dumps([{"a": 1}, {"a": 2}]))
    rows2, tok2 = claude_cli.parse_pg_query_response([item_list])
    assert rows2 == [{"a": 1}, {"a": 2}]
    assert tok2 is None


def test_viz_helpers():
    assert quote_pg_ident("Patient Name") == '"Patient Name"'
    assert quote_pg_ident('bad"col') == '"bad""col"'
    assert pg_type_to_logical(SimpleNamespace(name="int4")) == "quantitative"
    assert pg_type_to_logical(SimpleNamespace(name="timestamptz")) == "temporal"
    assert pg_type_to_logical(SimpleNamespace(name="text")) == "nominal"


def test_tls_config_authorization():
    tls = TLSConfig("certs")
    assert tls.is_client_authorized("claude-client") is True
    assert tls.is_client_authorized("unauthorized-hacker") is False
    assert tls.is_client_authorized("") is False
