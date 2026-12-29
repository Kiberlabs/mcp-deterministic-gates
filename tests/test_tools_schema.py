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


def test_zero_pii_or_r3_strings_in_repo() -> None:
    forbidden = (
        "chrome_flow_profile",
        "camoufox_gemini",
        "robo_overnight_cleaner",
        "outlook_token_cache",
        "kiberlabs.business@outlook.com",
    )
    phone_re = re.compile(r"\+34\s?6\d{2}")
    for path in list((REPO_ROOT / "src").rglob("*.py")) + [
        REPO_ROOT / "README.md",
        REPO_ROOT / "pyproject.toml",
        REPO_ROOT / "server.json",
    ]:
        content = path.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in content, f"Forbidden token {token} found in {path}"
        assert not phone_re.search(content), f"Phone pattern found in {path}"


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
