"""Validate tool arguments against the pinned JSON Schema.

Error messages name the failing location and rule but never echo argument values,
so they are safe to put in the audit log.
"""

from __future__ import annotations

from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError


def validate_args(args: dict[str, Any], schema: dict[str, Any] | None) -> list[str]:
    if not isinstance(args, dict):
        return ["arguments must be an object"]
    if not schema:
        # No schema pinned: only an empty argument object is acceptable.
        return [] if not args else ["tool has no input schema but arguments were given"]
    errors: list[str] = []
    props = schema.get("properties", {})
    extra = sorted(set(args) - set(props))
    if extra:
        errors.append(f"unexpected argument(s): {', '.join(extra)}")
    try:
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for err in validator.iter_errors(args):
            where = "/".join(str(p) for p in err.absolute_path) or "(root)"
            errors.append(f"{where}: violates '{err.validator}'")
    except SchemaError:
        errors.append("pinned schema is invalid")
    except Exception:  # a validator crash must never let a call through
        errors.append("schema validation failed")
    return errors
