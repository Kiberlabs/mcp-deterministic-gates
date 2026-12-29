"""Strict MCP tool schemas and argument validators for all 5 KiberLabs Apify Actors."""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

from mcp_deterministic_gates.models import ActorToolSpec, GateError


def _schema(
    properties: dict[str, dict[str, Any]],
    *,
    required: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


TOOL_SPECS: tuple[ActorToolSpec, ...] = (
    ActorToolSpec(
        name="spain_eu_b2b_tenders",
        actor_id="amagalhaes/spain-eu-b2b-tenders-intelligence",
        short_id="2OHKbcDriRbWenfUu",
        title="Spain & EU B2B Tenders Intelligence Gate",
        description=(
            "Extract active Spain & EU public B2B procurement opportunities from official TED Open Data v3 "
            "with SSRF validation and Tukey 1.5x IQR contract budget valuations."
        ),
        pricing_event="tender-record",
        required=("country", "maxItems"),
        input_schema=_schema(
            {
                "query": {
                    "type": "string",
                    "description": "Optional keyword filter (e.g., software, cloud, ciberseguridad, ERP).",
                    "default": "software",
                },
                "country": {
                    "type": "string",
                    "description": "Target European buyer country code (ISO 3166-1 alpha-3 or ALL).",
                    "enum": ["ESP", "PRT", "FRA", "DEU", "ITA", "ALL"],
                    "default": "ESP",
                },
                "cpvPrefix": {
                    "type": "string",
                    "description": "Optional EU CPV prefix (e.g., 72 for IT services, 48 for software).",
                    "default": "",
                },
                "minBudgetEur": {
                    "type": "integer",
                    "description": "Filter out tenders below this estimated EUR contract value.",
                    "minimum": 0,
                    "default": 0,
                },
                "maxItems": {
                    "type": "integer",
                    "description": "Maximum number of validated tender records to return (1-500).",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 50,
                },
                "minLiquidityScore": {
                    "type": "integer",
                    "description": "Threshold below which low_liquidity=true is flagged (0-100).",
                    "minimum": 0,
                    "maximum": 100,
                    "default": 20,
                },
                "maxConcurrency": {
                    "type": "integer",
                    "description": "Bounded async HTTP concurrency against TED Open Data v3 (1-10).",
                    "minimum": 1,
                    "maximum": 10,
                    "default": 4,
                },
                "customEndpointUrl": {
                    "type": "string",
                    "description": "Optional public HTTPS endpoint override (SSRF-validated).",
                    "default": "",
                },
            },
            required=("country", "maxItems"),
        ),
    ),
    ActorToolSpec(
        name="eu_invoice_verifactu_gate",
        actor_id="amagalhaes/eu-invoice-iban-verifactu-gate",
        short_id="x1Rb7DFUJS7BcyVvT",
        title="EU Invoice, IBAN MOD-97 & VeriFactu Audit Gate",
        description=(
            "Audit multi-format B2B invoices (JSON, UBL/Facturae XML, OCR text) with ISO 13616 IBAN MOD-97, "
            "Spanish NIF/CIF/NIE & VeriFactu readiness checks, and 3-way PO-GRN reconciliation."
        ),
        pricing_event="invoice-audit",
        input_schema=_schema(
            {
                "invoices": {
                    "type": "array",
                    "description": "Batch of invoice audit envelopes, raw invoice JSON objects, or XML/OCR strings.",
                    "items": {"anyOf": [{"type": "object"}, {"type": "string"}]},
                },
                "singleInvoice": {
                    "type": "string",
                    "description": "Optional single raw invoice payload (JSON string, UBL/Facturae XML, or OCR text).",
                    "default": "",
                },
                "purchaseOrder": {
                    "type": "object",
                    "description": "Optional default Purchase Order object for 3-way reconciliation.",
                    "default": {},
                },
                "goodsReceipt": {
                    "type": "object",
                    "description": "Optional default Goods Receipt (GRN) object for 3-way reconciliation.",
                    "default": {},
                },
                "approvedVendors": {
                    "type": "array",
                    "description": (
                        "Optional approved supplier VAT/NIF whitelist "
                        "(examples: 'ESB12345674', 'DE123456789')."
                    ),
                    "items": {"type": "string"},
                    "default": [],
                },
                "priorInvoices": {
                    "type": "array",
                    "description": "Optional prior invoice history for duplicate and 7-day near-duplicate checks.",
                    "items": {"type": "object"},
                    "default": [],
                },
                "inputFormat": {
                    "type": "string",
                    "description": "Default format sniff mode when an invoice item omits format.",
                    "enum": ["auto", "json", "xml", "text"],
                    "default": "auto",
                },
                "enableVerifactuChecks": {
                    "type": "boolean",
                    "description": "Run deterministic VeriFactu readiness & SHA-256 fingerprint checks.",
                    "default": True,
                },
                "strictVerifactuMode": {
                    "type": "boolean",
                    "description": "Add VERIFACTU_COMPLIANCE_GAP (REVIEW) when mandatory VeriFactu fields fail.",
                    "default": False,
                },
                "strictVendorWhitelist": {
                    "type": "boolean",
                    "description": "Flag UNAPPROVED_VENDOR (BLOCKED) when approvedVendors is non-empty and vendor is absent.",
                    "default": True,
                },
                "priceTolerancePct": {
                    "type": "number",
                    "description": "Allowed PO unit price variance percentage (0-50).",
                    "minimum": 0,
                    "maximum": 50,
                    "default": 3.0,
                },
                "moneyTolerance": {
                    "type": "number",
                    "description": "Allowed rounding tolerance for subtotal + tax = total (0-10).",
                    "minimum": 0,
                    "maximum": 10,
                    "default": 0.01,
                },
                "maxInvoices": {
                    "type": "integer",
                    "description": "Maximum number of invoices to process in one run (1-200).",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                },
                "sourceEndpointUrl": {
                    "type": "string",
                    "description": "Optional public HTTPS metadata URL (SSRF-validated).",
                    "default": "",
                },
            }
        ),
    ),
    ActorToolSpec(
        name="rag_citation_hallucination_gate",
        actor_id="amagalhaes/rag-citation-hallucination-gate",
        short_id="QaZUqiT2OGQklX5cC",
        title="Deterministic RAG Citation & Numeric Hallucination Gate",
        description=(
            "Verify RAG responses against a grounded corpus via SQLite FTS5, inline [doc_id#section] citations, "
            "fail-closed EU/US numeric parity, polarity checks, and homoglyph detection."
        ),
        pricing_event="eval-case",
        input_schema=_schema(
            {
                "corpus": {
                    "type": "array",
                    "description": "Array of source chunks {doc_id, section, title?, content} indexed into SQLite FTS5.",
                    "items": {"type": "object"},
                },
                "evalCases": {
                    "type": "array",
                    "description": "Array of RAG evaluation cases {case_id?, question, answer, expected_verdict?}.",
                    "items": {"type": "object"},
                },
                "question": {
                    "type": "string",
                    "description": "Optional single-case question (must be paired with answer).",
                    "default": "",
                },
                "answer": {
                    "type": "string",
                    "description": "Optional single-case RAG answer with [doc_id#section] citations (paired with question).",
                    "default": "",
                },
                "expectedVerdict": {
                    "type": "string",
                    "description": "Optional expected verdict for single-case evaluation.",
                    "enum": ["", "PASS", "ABSTAIN", "HALLUCINATION_BLOCKED"],
                    "default": "",
                },
                "suiteName": {
                    "type": "string",
                    "description": "Label assigned to the output EVAL_SCORECARD and reports.",
                    "default": "rag-eval-suite",
                },
                "minOverlap": {
                    "type": "number",
                    "description": "Minimum content-token overlap ratio (0.0-1.0).",
                    "minimum": 0,
                    "maximum": 1,
                    "default": 0.25,
                },
                "strictLocaleMode": {
                    "type": "boolean",
                    "description": "Fail closed on unresolved EU/US numeric separator conflicts.",
                    "default": True,
                },
                "maxCases": {
                    "type": "integer",
                    "description": "Maximum number of evaluation cases processed in one run (1-500).",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 100,
                },
                "maxCorpusChunks": {
                    "type": "integer",
                    "description": "Maximum number of corpus chunks indexed into SQLite WAL + FTS5 (1-1000).",
                    "minimum": 1,
                    "maximum": 1000,
                    "default": 500,
                },
                "includeMarkdownReport": {
                    "type": "boolean",
                    "description": "Persist Markdown scorecard to EVAL_REPORT_MD in the Default Key-Value Store.",
                    "default": True,
                },
                "includeCsvReport": {
                    "type": "boolean",
                    "description": "Persist OWASP formula-neutralized CSV scorecard to EVAL_REPORT_CSV.",
                    "default": False,
                },
                "sourceEndpointUrl": {
                    "type": "string",
                    "description": "Optional public HTTPS reference URL (SSRF-validated).",
                    "default": "",
                },
            }
        ),
    ),
    ActorToolSpec(
        name="b2b_lead_triage_gdpr_gate",
        actor_id="amagalhaes/b2b-lead-triage-gdpr-gate",
        short_id="bbbEr4GFTDz1XzkZs",
        title="B2B Lead Triage, Multilingual NLU & GDPR Opt-Out Gate",
        description=(
            "Qualify inbound B2B leads in ES/EN/PT/CA with zero-LLM NLU, [kKmM] budget parsing, "
            "GDPR/RGPD opt-out silencing, anti-scam protection, and stateful session carry-over."
        ),
        pricing_event="lead-triage",
        input_schema=_schema(
            {
                "leads": {
                    "type": "array",
                    "description": "Array of inbound lead message objects or raw message strings.",
                    "items": {"anyOf": [{"type": "object"}, {"type": "string"}]},
                },
                "singleMessage": {
                    "type": "string",
                    "description": "Optional single inbound message (raw text or JSON object string).",
                    "default": "",
                },
                "vertical": {
                    "type": "string",
                    "description": "Vertical-specific NLU service taxonomy.",
                    "enum": ["general", "dental_clinic", "real_estate", "legal_tax"],
                    "default": "general",
                },
                "defaultLang": {
                    "type": "string",
                    "description": "Fallback language hint when lexical cues tie.",
                    "enum": ["auto", "es", "en", "pt", "ca"],
                    "default": "auto",
                },
                "minBudgetEur": {
                    "type": "number",
                    "description": "Lower bound for extracted currency amounts (0-250000).",
                    "minimum": 0,
                    "maximum": 250000,
                    "default": 50,
                },
                "maxBudgetEur": {
                    "type": "number",
                    "description": "Upper bound for extracted currency amounts (50-10000000).",
                    "minimum": 50,
                    "maximum": 10000000,
                    "default": 250000,
                },
                "strictAntiScam": {
                    "type": "boolean",
                    "description": "Block crypto/casino spam, >=3 URL floods, and advance-fee scams into SPAM_BLOCKED.",
                    "default": True,
                },
                "priorSessions": {
                    "type": "array",
                    "description": "Optional pre-existing per-(channel, sender_id) session snapshots.",
                    "items": {"type": "object"},
                    "default": [],
                },
                "maxLeads": {
                    "type": "integer",
                    "description": "Maximum number of lead messages to triage in one run (1-200).",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                },
                "sourceEndpointUrl": {
                    "type": "string",
                    "description": "Optional public HTTPS webhook metadata URL (SSRF-validated).",
                    "default": "",
                },
            }
        ),
    ),
    ActorToolSpec(
        name="ecommerce_tukey_margin_sieve",
        actor_id="amagalhaes/ecommerce-price-tukey-margin-sieve",
        short_id="lv9DITd9CMM278UFd",
        title="E-Commerce Price Tukey IQR, Liquidity & Net-Margin Sieve",
        description=(
            "Prune noisy comparable market prices with Tukey 1.5x IQR, compute P35/P40/P45 resale benchmarks & "
            "0-100 liquidity scores, enforce EU/SLA/net-margin gates, and detect supplier price drops."
        ),
        pricing_event="sku-sieve",
        input_schema=_schema(
            {
                "products": {
                    "type": "array",
                    "description": "Array of supplier SKU objects (1-200 SKUs).",
                    "items": {"type": "object"},
                },
                "singleProduct": {
                    "type": "string",
                    "description": "Optional single SKU JSON object string.",
                    "default": "",
                },
                "marketplaceFeePct": {
                    "type": "number",
                    "description": "Marketplace selling fee percentage (0-79).",
                    "minimum": 0,
                    "maximum": 79,
                    "default": 12.0,
                },
                "returnReservePct": {
                    "type": "number",
                    "description": "Reserve percentage for returns/chargebacks (0-49).",
                    "minimum": 0,
                    "maximum": 49,
                    "default": 4.0,
                },
                "minNetMarginPct": {
                    "type": "number",
                    "description": "Minimum net margin percentage required to pass Stage 2 Margin Sieve (0-99).",
                    "minimum": 0,
                    "maximum": 99,
                    "default": 18.0,
                },
                "minNetProfitEur": {
                    "type": "number",
                    "description": "Minimum net unit profit in EUR required to pass Stage 2 Margin Sieve.",
                    "minimum": 0,
                    "maximum": 1000000,
                    "default": 8.0,
                },
                "maxDeliveryDays": {
                    "type": "integer",
                    "description": "Maximum allowed supplier delivery lead time in days (1-90).",
                    "minimum": 1,
                    "maximum": 90,
                    "default": 5,
                },
                "minRating": {
                    "type": "number",
                    "description": "Minimum rating (0.0-5.0) required to pass Stage 1 Hard Gate.",
                    "minimum": 0,
                    "maximum": 5,
                    "default": 4.2,
                },
                "requireEuDispatch": {
                    "type": "boolean",
                    "description": "Reject SKUs with ships_from_eu=false at Stage 1 Hard Gate.",
                    "default": True,
                },
                "priceDropAlertPct": {
                    "type": "number",
                    "description": "Minimum percentage supplier price drop to trigger an alert (0.1-99).",
                    "minimum": 0.1,
                    "maximum": 99,
                    "default": 10.0,
                },
                "minLiquidityScore": {
                    "type": "integer",
                    "description": "Threshold below which low_liquidity=true is flagged (0-100).",
                    "minimum": 0,
                    "maximum": 100,
                    "default": 20,
                },
                "anchorCapRatio": {
                    "type": "number",
                    "description": "Caps P40 comparable resale valuation at anchor_cap_eur * anchorCapRatio (0.1-1.0).",
                    "minimum": 0.1,
                    "maximum": 1.0,
                    "default": 0.78,
                },
                "priorPrices": {
                    "type": "object",
                    "description": "Optional map of sku -> previous_price_eur or {price, recorded_at}.",
                    "default": {},
                },
                "maxProducts": {
                    "type": "integer",
                    "description": "Maximum number of SKUs to evaluate in one run (1-200).",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                },
                "sourceEndpointUrl": {
                    "type": "string",
                    "description": "Optional public HTTPS metadata URL (SSRF-validated).",
                    "default": "",
                },
            }
        ),
    ),
)

TOOLS_BY_NAME: dict[str, ActorToolSpec] = {spec.name: spec for spec in TOOL_SPECS}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": spec.name,
        "title": spec.title,
        "description": spec.description,
        "inputSchema": spec.input_schema,
    }
    for spec in TOOL_SPECS
]

DEMO_DEFAULT_ARGUMENTS: dict[str, dict[str, Any]] = {
    "spain_eu_b2b_tenders": {"country": "ESP", "query": "software", "maxItems": 10},
    "eu_invoice_verifactu_gate": {"inputFormat": "auto", "enableVerifactuChecks": True, "maxInvoices": 10},
    "rag_citation_hallucination_gate": {"suiteName": "mcp-offline-demo", "strictLocaleMode": True},
    "b2b_lead_triage_gdpr_gate": {"vertical": "general", "defaultLang": "auto", "maxLeads": 10},
    "ecommerce_tukey_margin_sieve": {"marketplaceFeePct": 12.0, "returnReservePct": 4.0, "maxProducts": 10},
}


_ITEM_NONE = 0
_ITEM_OBJECT = 1
_ITEM_STRING = 2
_ITEM_OBJECT_OR_STRING = 3

_CROSS_NONE = 0
_CROSS_LEAD_TRIAGE = 1
_CROSS_ECOMMERCE_SIEVE = 2
_CROSS_RAG_GATE = 3


_T_STR = 1
_T_BOOL = 2
_T_INT = 3
_T_NUM = 4
_T_ARR = 5
_T_OBJ = 6
_T_OTHER = 0

_TYPE_TAG_MAP = {
    "string": _T_STR,
    "boolean": _T_BOOL,
    "integer": _T_INT,
    "number": _T_NUM,
    "array": _T_ARR,
    "object": _T_OBJ,
}


@dataclass(frozen=True, slots=True)
class _FieldValidator:
    type_tag: int
    item_mode: int
    enum_set: frozenset[Any] | None
    enum_raw: list[Any] | None
    minimum: int | float | None
    maximum: int | float | None


@dataclass(frozen=True, slots=True)
class _ToolValidator:
    valid_keys: frozenset[str]
    required: tuple[str, ...]
    fields: dict[str, _FieldValidator]
    cross_check_mode: int


def _compile_field_validator(schema: dict[str, Any]) -> _FieldValidator:
    expected_type = str(schema.get("type", ""))
    item_mode = _ITEM_NONE
    if expected_type == "array":
        items_schema = schema.get("items", {})
        allowed = items_schema.get("type")
        if allowed == "object":
            item_mode = _ITEM_OBJECT
        elif allowed == "string":
            item_mode = _ITEM_STRING
        elif isinstance(allowed, list):
            item_mode = _ITEM_OBJECT_OR_STRING
        elif isinstance(items_schema.get("anyOf"), list):
            any_types = {
                branch.get("type")
                for branch in items_schema["anyOf"]
                if isinstance(branch, dict)
            }
            if any_types == {"object", "string"}:
                item_mode = _ITEM_OBJECT_OR_STRING
            elif any_types == {"object"}:
                item_mode = _ITEM_OBJECT
            elif any_types == {"string"}:
                item_mode = _ITEM_STRING

    enum_raw = schema.get("enum")
    enum_set = frozenset(enum_raw) if enum_raw is not None else None
    return _FieldValidator(
        type_tag=_TYPE_TAG_MAP.get(expected_type, _T_OTHER),
        item_mode=item_mode,
        enum_set=enum_set,
        enum_raw=enum_raw,
        minimum=schema.get("minimum"),
        maximum=schema.get("maximum"),
    )


def _compile_tool_validator(spec: ActorToolSpec) -> _ToolValidator:
    properties = spec.input_schema["properties"]
    if spec.name == "b2b_lead_triage_gdpr_gate":
        cross_mode = _CROSS_LEAD_TRIAGE
    elif spec.name == "ecommerce_tukey_margin_sieve":
        cross_mode = _CROSS_ECOMMERCE_SIEVE
    elif spec.name == "rag_citation_hallucination_gate":
        cross_mode = _CROSS_RAG_GATE
    else:
        cross_mode = _CROSS_NONE

    return _ToolValidator(
        valid_keys=frozenset(properties.keys()),
        required=spec.required,
        fields={k: _compile_field_validator(v) for k, v in properties.items()},
        cross_check_mode=cross_mode,
    )


_TOOL_VALIDATORS: dict[str, _ToolValidator] = {
    spec.name: _compile_tool_validator(spec) for spec in TOOL_SPECS
}


def _validate_field(key: str, val: Any, fv: _FieldValidator) -> None:
    tag = fv.type_tag
    if tag == _T_STR:
        if not isinstance(val, str):
            raise GateError(f"Parameter '{key}' must be a string", code="INVALID_PARAMS")
        if fv.enum_set is not None and val not in fv.enum_set:
            raise GateError(f"Parameter '{key}' must be one of {fv.enum_raw}", code="INVALID_PARAMS")
        return
    if tag == _T_INT:
        if isinstance(val, bool) or not isinstance(val, int):
            raise GateError(f"Parameter '{key}' must be an integer", code="INVALID_PARAMS")
        if fv.minimum is not None and val < fv.minimum:
            raise GateError(f"Parameter '{key}' must be >= {fv.minimum}", code="INVALID_PARAMS")
        if fv.maximum is not None and val > fv.maximum:
            raise GateError(f"Parameter '{key}' must be <= {fv.maximum}", code="INVALID_PARAMS")
        if fv.enum_set is not None and val not in fv.enum_set:
            raise GateError(f"Parameter '{key}' must be one of {fv.enum_raw}", code="INVALID_PARAMS")
        return
    if tag == _T_BOOL:
        if not isinstance(val, bool):
            raise GateError(f"Parameter '{key}' must be a boolean", code="INVALID_PARAMS")
        if fv.enum_set is not None and val not in fv.enum_set:
            raise GateError(f"Parameter '{key}' must be one of {fv.enum_raw}", code="INVALID_PARAMS")
        return
    if tag == _T_NUM:
        if (
            isinstance(val, bool)
            or not isinstance(val, (int, float))
            or (isinstance(val, float) and not math.isfinite(val))
        ):
            raise GateError(f"Parameter '{key}' must be a finite number", code="INVALID_PARAMS")
        if fv.minimum is not None and val < fv.minimum:
            raise GateError(f"Parameter '{key}' must be >= {fv.minimum}", code="INVALID_PARAMS")
        if fv.maximum is not None and val > fv.maximum:
            raise GateError(f"Parameter '{key}' must be <= {fv.maximum}", code="INVALID_PARAMS")
        if fv.enum_set is not None and val not in fv.enum_set:
            raise GateError(f"Parameter '{key}' must be one of {fv.enum_raw}", code="INVALID_PARAMS")
        return
    if tag == _T_ARR:
        if not isinstance(val, list):
            raise GateError(f"Parameter '{key}' must be an array", code="INVALID_PARAMS")
        item_mode = fv.item_mode
        if item_mode == _ITEM_OBJECT:
            for idx, item in enumerate(val):
                if not isinstance(item, dict):
                    raise GateError(f"Parameter '{key}[{idx}]' must be an object", code="INVALID_PARAMS")
        elif item_mode == _ITEM_STRING:
            for idx, item in enumerate(val):
                if not isinstance(item, str):
                    raise GateError(f"Parameter '{key}[{idx}]' must be a string", code="INVALID_PARAMS")
        elif item_mode == _ITEM_OBJECT_OR_STRING:
            for idx, item in enumerate(val):
                if not isinstance(item, (dict, str)):
                    raise GateError(
                        f"Parameter '{key}[{idx}]' must be an object or string",
                        code="INVALID_PARAMS",
                    )
    elif tag == _T_OBJ:
        if not isinstance(val, dict):
            raise GateError(f"Parameter '{key}' must be an object", code="INVALID_PARAMS")

    if fv.enum_set is not None and val not in fv.enum_set:
        raise GateError(
            f"Parameter '{key}' must be one of {fv.enum_raw}",
            code="INVALID_PARAMS",
        )
    if fv.minimum is not None and isinstance(val, (int, float)) and not isinstance(val, bool):
        if val < fv.minimum:
            raise GateError(
                f"Parameter '{key}' must be >= {fv.minimum}",
                code="INVALID_PARAMS",
            )
    if fv.maximum is not None and isinstance(val, (int, float)) and not isinstance(val, bool):
        if val > fv.maximum:
            raise GateError(
                f"Parameter '{key}' must be <= {fv.maximum}",
                code="INVALID_PARAMS",
            )


def _check_value_type(key: str, val: Any, schema: dict[str, Any]) -> None:
    _validate_field(key, val, _compile_field_validator(schema))


def _validate_tool_args_dict(tool_name: str, args: Any) -> dict[str, Any]:
    """Validate tool arguments against the precompiled Actor schema without copying."""
    validator = _TOOL_VALIDATORS.get(tool_name)
    if validator is None:
        raise GateError(f"Unknown tool: {tool_name}", code="UNKNOWN_TOOL")

    if args is None:
        checked: dict[str, Any] = {}
    elif isinstance(args, dict):
        checked = args
    else:
        raise GateError("Tool arguments must be a JSON object", code="INVALID_PARAMS")

    if checked:
        fields = validator.fields
        for key, val in checked.items():
            fv = fields.get(key)
            if fv is None:
                unknown = sorted(checked.keys() - validator.valid_keys)
                raise GateError(
                    f"Unknown parameter(s) for {tool_name}: {', '.join(unknown)}",
                    code="INVALID_PARAMS",
                )
            _validate_field(key, val, fv)

        for req_key in validator.required:
            if req_key not in checked:
                raise GateError(
                    f"Missing required parameter '{req_key}' for {tool_name}",
                    code="INVALID_PARAMS",
                )
    elif validator.required:
        raise GateError(
            f"Missing required parameter '{validator.required[0]}' for {tool_name}",
            code="INVALID_PARAMS",
        )

    # Cross-field constraints matching the underlying Apify Actors
    cross_mode = validator.cross_check_mode
    if cross_mode == _CROSS_LEAD_TRIAGE:
        if checked:
            min_b = float(checked.get("minBudgetEur", 50))
            max_b = float(checked.get("maxBudgetEur", 250000))
            if max_b < min_b:
                raise GateError("maxBudgetEur must be >= minBudgetEur", code="INVALID_PARAMS")
    elif cross_mode == _CROSS_ECOMMERCE_SIEVE:
        if checked:
            fee = float(checked.get("marketplaceFeePct", 12.0))
            res = float(checked.get("returnReservePct", 4.0))
            if fee + res >= 100.0:
                raise GateError(
                    "marketplaceFeePct + returnReservePct must be < 100",
                    code="INVALID_PARAMS",
                )
    elif cross_mode == _CROSS_RAG_GATE:
        if checked:
            q = checked.get("question", "")
            a = checked.get("answer", "")
            if bool(q.strip()) != bool(a.strip()):
                raise GateError(
                    "question and answer must both be provided together for single-case evaluation",
                    code="INVALID_PARAMS",
                )

    return checked


def validate_tool_arguments(tool_name: str, arguments: Any) -> dict[str, Any]:
    """Validate tool arguments strictly against the Actor's JSON Schema."""
    return _validate_tool_args_dict(tool_name, arguments)
