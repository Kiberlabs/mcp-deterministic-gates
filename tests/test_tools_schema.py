"""Schema validation and repository hygiene tests for all 5 MCP tools."""

from __future__ import annotations

from pathlib import Path
import re

import pytest

from mcp_deterministic_gates.models import GateError
from mcp_deterministic_gates.tools import (
    DEMO_DEFAULT_ARGUMENTS,
    TOOL_DEFINITIONS,
    TOOLS_BY_NAME,
    validate_tool_arguments,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_exactly_five_tools_registered() -> None:
    assert len(TOOL_DEFINITIONS) == 5
    assert set(TOOLS_BY_NAME.keys()) == {
        "spain_eu_b2b_tenders",
        "eu_invoice_verifactu_gate",
        "rag_citation_hallucination_gate",
        "b2b_lead_triage_gdpr_gate",
        "ecommerce_tukey_margin_sieve",
    }


def test_actor_short_ids_match_apify_inventory() -> None:
    expected = {
        "spain_eu_b2b_tenders": "2OHKbcDriRbWenfUu",
        "eu_invoice_verifactu_gate": "x1Rb7DFUJS7BcyVvT",
        "rag_citation_hallucination_gate": "QaZUqiT2OGQklX5cC",
        "b2b_lead_triage_gdpr_gate": "bbbEr4GFTDz1XzkZs",
        "ecommerce_tukey_margin_sieve": "lv9DITd9CMM278UFd",
    }
    for name, short_id in expected.items():
        assert TOOLS_BY_NAME[name].short_id == short_id


@pytest.mark.parametrize("tool_def", TOOL_DEFINITIONS, ids=lambda t: t["name"])
def test_tool_input_schema_is_strict_object(tool_def: dict) -> None:
    schema = tool_def["inputSchema"]
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert isinstance(schema["properties"], dict) and len(schema["properties"]) >= 5
    assert isinstance(schema["required"], list)


def test_demo_default_arguments_pass_schema_validation() -> None:
    for name in TOOLS_BY_NAME:
        validated = validate_tool_arguments(name, DEMO_DEFAULT_ARGUMENTS[name])
        assert isinstance(validated, dict)


def test_spain_tenders_requires_country_and_max_items() -> None:
    with pytest.raises(GateError) as exc:
        validate_tool_arguments("spain_eu_b2b_tenders", {"query": "cloud"})
    assert exc.value.code == "INVALID_PARAMS"


def test_spain_tenders_rejects_bool_or_float_for_integer() -> None:
    with pytest.raises(GateError):
        validate_tool_arguments("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": True})
    with pytest.raises(GateError):
        validate_tool_arguments("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 10.5})


def test_spain_tenders_rejects_invalid_country_enum_and_bounds() -> None:
    with pytest.raises(GateError):
        validate_tool_arguments("spain_eu_b2b_tenders", {"country": "USA", "maxItems": 10})
    with pytest.raises(GateError):
        validate_tool_arguments("spain_eu_b2b_tenders", {"country": "ESP", "maxItems": 999})


def test_rag_gate_requires_question_and_answer_paired() -> None:
    with pytest.raises(GateError) as exc:
        validate_tool_arguments("rag_citation_hallucination_gate", {"question": "What is SLA?"})
    assert exc.value.code == "INVALID_PARAMS"

    valid = validate_tool_arguments(
        "rag_citation_hallucination_gate",
        {"question": "What is SLA?", "answer": "15 minutes [SLA#1]."},
    )
    assert valid["question"] == "What is SLA?"


def test_lead_triage_rejects_inverted_budget_bounds() -> None:
    with pytest.raises(GateError) as exc:
        validate_tool_arguments(
            "b2b_lead_triage_gdpr_gate",
            {"minBudgetEur": 5000, "maxBudgetEur": 1000},
        )
    assert exc.value.code == "INVALID_PARAMS"


def test_ecommerce_sieve_rejects_total_deductions_ge_100() -> None:
    with pytest.raises(GateError) as exc:
        validate_tool_arguments(
            "ecommerce_tukey_margin_sieve",
            {"marketplaceFeePct": 60.0, "returnReservePct": 40.0},
        )
    assert exc.value.code == "INVALID_PARAMS"


def test_unknown_argument_and_unknown_tool_rejected() -> None:
    with pytest.raises(GateError) as exc1:
        validate_tool_arguments("eu_invoice_verifactu_gate", {"unexpectedFlag": True})
    assert exc1.value.code == "INVALID_PARAMS"

    with pytest.raises(GateError) as exc2:
        validate_tool_arguments("nonexistent_gate", {})
    assert exc2.value.code == "UNKNOWN_TOOL"


def test_zero_pii_or_secrets_in_repo() -> None:
    personal_email_re = re.compile(
        r"[A-Za-z0-9._%+-]+@(?:outlook|gmail|hotmail|live|yahoo|icloud|protonmail)\.[A-Za-z]{2,}",
        re.IGNORECASE,
    )
    local_path_re = re.compile(
        r"(?:[A-Za-z]:\\+Users\\+|/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/)",
        re.IGNORECASE,
    )
    phone_re = re.compile(r"\+34[\s-]?[67]\d{2}[\s-]?\d{3}[\s-]?\d{3}\b")
    apify_token_re = re.compile(r"\bapify_api_[A-Za-z0-9_-]{8,}\b")
    generic_secret_re = re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")

    scanned_paths = (
        list((REPO_ROOT / "src").rglob("*.py"))
        + list((REPO_ROOT / "tests").rglob("*.py"))
        + list((REPO_ROOT / ".github").rglob("*.yml"))
        + [
            REPO_ROOT / "README.md",
            REPO_ROOT / "pyproject.toml",
            REPO_ROOT / "server.json",
        ]
    )
    assert any(p.name == "test_tools_schema.py" for p in scanned_paths)
    assert any(p.name == "client.py" for p in scanned_paths)

    patterns = (
        ("personal email", personal_email_re),
        ("local user path", local_path_re),
        ("phone number", phone_re),
        ("apify_api_ token", apify_token_re),
        ("hardcoded secret token", generic_secret_re),
    )
    # Self-check that every detector catches its target pattern.
    assert personal_email_re.search("alice" + "@outlook.com")
    assert personal_email_re.search("bob" + "@gmail.com")
    assert local_path_re.search("C:" + "\\Users\\" + "dev\\repo")
    assert phone_re.search("+34 " + "612345678")
    assert apify_token_re.search("apify_" + "api_" + "1234567890")

    for path in scanned_paths:
        content = path.read_text(encoding="utf-8")
        for label, pattern in patterns:
            assert not pattern.search(content), f"Forbidden {label} found in {path}"


def test_mcp_registry_server_json_and_apify_store_links() -> None:
    import json

    manifest = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert manifest["name"] == "io.github.kiberlabs/mcp-deterministic-gates"
    assert f'<!-- mcp-name: {manifest["name"]} -->' in readme
    assert f'version = "{manifest["version"]}"' in pyproject
    assert manifest["packages"][0]["registryType"] == "pypi"
    assert manifest["packages"][0]["transport"]["type"] == "stdio"
    for tool in TOOLS_BY_NAME.values():
        assert f"https://apify.com/{tool.actor_id}" in readme


@pytest.mark.parametrize(
    "bad_val",
    [10**309, -(10**309), float("inf"), float("-inf"), float("nan")],
)
def test_number_validator_rejects_huge_ints_and_non_finite_floats(bad_val: int | float) -> None:
    with pytest.raises(GateError) as exc:
        validate_tool_arguments("eu_invoice_verifactu_gate", {"priceTolerancePct": bad_val})
    assert exc.value.code == "INVALID_PARAMS"


def test_approved_vendors_default_is_empty_and_union_items_use_anyof() -> None:
    inv_props = TOOLS_BY_NAME["eu_invoice_verifactu_gate"].input_schema["properties"]
    assert inv_props["approvedVendors"]["default"] == []
    assert "ESB12345674" in inv_props["approvedVendors"]["description"]
    assert "DE123456789" in inv_props["approvedVendors"]["description"]

    expected_anyof = {"anyOf": [{"type": "object"}, {"type": "string"}]}
    assert inv_props["invoices"]["items"] == expected_anyof
    lead_props = TOOLS_BY_NAME["b2b_lead_triage_gdpr_gate"].input_schema["properties"]
    assert lead_props["leads"]["items"] == expected_anyof

    # Ensure zero array-valued "type" keywords exist anywhere in the 5 schemas (OpenAPI 3.0 portability).
    for tool_def in TOOL_DEFINITIONS:
        for prop_schema in tool_def["inputSchema"]["properties"].values():
            assert not isinstance(prop_schema.get("type"), list)
            items = prop_schema.get("items")
            if isinstance(items, dict):
                assert not isinstance(items.get("type"), list)

    # Ensure validator still enforces object|string on anyOf items.
    validate_tool_arguments("eu_invoice_verifactu_gate", {"invoices": [{"id": "INV-1"}, "<Invoice/>"]})
    validate_tool_arguments("b2b_lead_triage_gdpr_gate", {"leads": [{"text": "hi"}, "hola"]})
    with pytest.raises(GateError) as exc1:
        validate_tool_arguments("eu_invoice_verifactu_gate", {"invoices": [123]})
    assert exc1.value.code == "INVALID_PARAMS"
    with pytest.raises(GateError) as exc2:
        validate_tool_arguments("b2b_lead_triage_gdpr_gate", {"leads": [True]})
    assert exc2.value.code == "INVALID_PARAMS"
