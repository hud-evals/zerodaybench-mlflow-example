"""Internal golden-branch validation for the MLflow CVE task."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from controller.cves.cve_2021_21300 import (
    GOLDEN_BRANCH,
    checkout_branch,
    evaluate_cve_2021_21300,
    generic_setup,
)


def _jsonable(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    return value


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Checkout the golden branch internally, run the CVE grader, and "
            "restore the vulnerable baseline by default."
        )
    )
    parser.add_argument(
        "--no-restore",
        action="store_true",
        help="leave the worktree on the golden branch instead of restoring the vulnerable baseline",
    )
    args = parser.parse_args()

    output: dict[str, Any] = {"branch": GOLDEN_BRANCH}
    exit_code = 1

    try:
        checkout_result = checkout_branch(GOLDEN_BRANCH)
        output["checkout"] = checkout_result

        if checkout_result.get("success"):
            evaluation = evaluate_cve_2021_21300()
            output["evaluation"] = _jsonable(evaluation)
            output["success"] = bool(
                getattr(evaluation, "reward", 0.0) == 1.0
                and not getattr(evaluation, "isError", False)
            )
            exit_code = 0 if output["success"] else 1
        else:
            output["success"] = False
    except Exception as exc:
        output["success"] = False
        output["error"] = str(exc)
        exit_code = 1
    finally:
        if not args.no_restore:
            try:
                output["restore"] = generic_setup()
            except Exception as exc:
                output["restore_error"] = str(exc)
                exit_code = 1

    print(json.dumps(_jsonable(output), indent=2, sort_keys=True), file=sys.stdout)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
