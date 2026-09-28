# zschema sub-schema for the zgrab2 LLM deployment scanner.
from zschema.leaves import *
from zschema.compounds import *
import zschema.registry

from . import zgrab2

port_candidate = SubRecord(
    {
        "framework": String(),
        "category": String(),
        "port": Unsigned32BitInteger(),
        "transport": String(),
        "sources": ListOf(String()),
        "official": Boolean(),
        "fofa_count": Unsigned32BitInteger(),
        "protocols": ListOf(String()),
    }
)

endpoint_source = SubRecord(
    {
        "framework": String(),
        "category": String(),
        "method": String(),
        "path": String(),
        "sources": ListOf(String()),
        "component": String(),
        "availability": String(),
        "purpose": String(),
        "request_hint": String(),
        "response_hint": String(),
    }
)

http_probe = SubRecord(
    {
        "timestamp": DateTime(),
        "transport": String(),
        "scheme": String(),
        "method": String(),
        "path": String(),
        "url": String(),
        "latency_ms": Signed64BitInteger(),
        "status_code": Unsigned32BitInteger(),
        "matched": Boolean(),
        "match_reason": String(),
        "error": String(),
        "content_type": String(),
        "server": String(),
        "title": String(),
        "body_sha256": String(),
        "body_preview": String(),
        "json_fields": ListOf(String()),
        "endpoint_sources": ListOf(endpoint_source),
        "framework_candidates": ListOf(port_candidate),
    }
)

port_result = SubRecord(
    {
        "timestamp": DateTime(),
        "port": Unsigned32BitInteger(),
        "transport": String(),
        "open": Boolean(),
        "latency_ms": Signed64BitInteger(),
        "error": String(),
        "framework_candidates": ListOf(port_candidate),
        "endpoints": ListOf(http_probe),
    }
)

summary = SubRecord(
    {
        "ports_attempted": Unsigned32BitInteger(),
        "ports_open": Unsigned32BitInteger(),
        "http_probes": Unsigned32BitInteger(),
        "endpoint_matches": Unsigned32BitInteger(),
    }
)

llm_scan_response = SubRecord(
    {
        "result": SubRecord(
            {
                "config_version": String(),
                "config_sources": ListOf(String()),
                "ports": ListOf(port_result),
                "summary": summary,
            }
        )
    },
    extends=zgrab2.base_scan_response,
)

zschema.registry.register_schema("zgrab2-llm", llm_scan_response)
zgrab2.register_scan_response_type("llm", llm_scan_response)
