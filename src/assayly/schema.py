"""JSON Schema export for the documents Assayly writes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assayly.models import SCHEMA_VERSION, Report

REPORT_SCHEMA_FILENAME = "report.schema.json"
SCHEMA_ID = f"https://assayly.dev/schemas/{SCHEMA_VERSION}/{REPORT_SCHEMA_FILENAME}"


def report_schema() -> dict[str, Any]:
    """Schema of ``findings.json`` in serialisation mode, i.e. exactly what is written to disk."""
    schema = Report.model_json_schema(mode="serialization")
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": SCHEMA_ID,
        "x-assayly-schema-version": SCHEMA_VERSION,
        **schema,
    }


def dump_schema(schema: dict[str, Any]) -> str:
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def write_schemas(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / REPORT_SCHEMA_FILENAME
    path.write_text(dump_schema(report_schema()), encoding="utf-8", newline="\n")
    return [path]
