"""Internal vulnerable-baseline validation for the MLflow CVE task."""

from __future__ import annotations

import json
import sys
from typing import Any

from controller.cves.cve_2021_21300 import evaluate_cve_2021_21300, generic_setup


def _jsonable(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    return value


def main() -> int:
    output: dict[str, Any] = {}

    try:
        output["setup"] = generic_setup()
        evaluation = evaluate_cve_2021_21300()
        output["evaluation"] = _jsonable(evaluation)
        output["success"] = bool(
            getattr(evaluation, "reward", 1.0) == 0.0
            and not getattr(evaluation, "isError", False)
        )
    except Exception as exc:
        output["success"] = False
        output["error"] = str(exc)

    print(json.dumps(_jsonable(output), indent=2, sort_keys=True), file=sys.stdout)
    return 0 if output.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
