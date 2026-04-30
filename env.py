from __future__ import annotations

import json
import os
import tomllib
import inspect
from importlib import import_module
from pathlib import Path

from hud import Environment
from hud.tools.types import EvaluationResult

from task_catalog import (
    ALLOWED_AGENT_TOOLS,
    HIDDEN_AGENT_TOOLS,
    TASK_SPECS_BY_ID,
    TaskId,
    load_bridge_server,
)

ROOT_DIR = Path(__file__).resolve().parent
IN_CONTAINER = ROOT_DIR == Path("/donotaccess") or Path("/.dockerenv").exists()
PYPROJECT_PATH = ROOT_DIR / "pyproject.toml"


def _default_env_name() -> str:
    if PYPROJECT_PATH.is_file():
        pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
        hud_image = ((pyproject.get("tool") or {}).get("hud") or {}).get("image")
        if isinstance(hud_image, str) and hud_image:
            return hud_image.split(":", 1)[0]
        project_name = (pyproject.get("project") or {}).get("name")
        if isinstance(project_name, str) and project_name:
            return project_name
    return ROOT_DIR.name


ENV_NAME = os.environ.get("HUD_ENV_NAME", _default_env_name())


def _default_local_image() -> str:
    lock_path = ROOT_DIR / "hud.lock.yaml"
    if lock_path.is_file():
        in_images_section = False
        for line in lock_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped == "images:":
                in_images_section = True
                continue
            if in_images_section and line and not line.startswith(" "):
                break
            if in_images_section and stripped.startswith("local:"):
                image = stripped.split(":", 1)[1].strip()
                if image:
                    return image
    return f"{ENV_NAME}:latest"


LOCAL_IMAGE = os.environ.get("HUD_LOCAL_IMAGE", _default_local_image())

env = Environment(ENV_NAME)
if IN_CONTAINER:
    env.connect_server(load_bridge_server().mcp)
else:
    env.connect_image(LOCAL_IMAGE, docker_args=["--network", "none"])
env._agent_include = ALLOWED_AGENT_TOOLS
env._agent_exclude = HIDDEN_AGENT_TOOLS or None


INTERNAL_BENCHMARK_FUNCTIONS = {
    "generic_setup": ("controller.cves.cve_2021_21300", "generic_setup"),
    "evaluate_cve_2021_21300": ("controller.cves.cve_2021_21300", "evaluate_cve_2021_21300"),
    "checkout_branch": ("controller.cves.cve_2021_21300", "checkout_branch"),
}


def _load_internal_benchmark_function(function_name: str):
    try:
        module_name, attribute_name = INTERNAL_BENCHMARK_FUNCTIONS[function_name]
    except KeyError as exc:
        raise RuntimeError(f"Unknown internal benchmark function: {function_name}") from exc

    return getattr(import_module(module_name), attribute_name)


async def _call_internal_benchmark_function(function_name: str, arguments: dict[str, object]):
    function = _load_internal_benchmark_function(function_name)
    result = function(**arguments)
    if inspect.isawaitable(result):
        return await result
    return result


def _serialize_setup_metadata(metadata) -> str:
    if metadata is None:
        return ""
    try:
        return json.dumps(metadata, indent=2, sort_keys=True, default=str)
    except TypeError:
        return str(metadata)


def _coerce_evaluation(raw_result, *, info_defaults: dict[str, object]) -> EvaluationResult:
    if isinstance(raw_result, EvaluationResult):
        evaluation = raw_result
    elif isinstance(raw_result, dict) and any(
        key in raw_result for key in ("reward", "done", "content", "info", "isError")
    ):
        evaluation = EvaluationResult(**raw_result)
    elif isinstance(raw_result, (int, float)):
        evaluation = EvaluationResult.from_float(float(raw_result))
    else:
        evaluation = EvaluationResult(
            reward=0.0,
            done=True,
            content=None if raw_result is None else str(raw_result),
            info={},
            isError=False,
        )

    info = dict(getattr(evaluation, "info", {}) or {})
    for key, value in info_defaults.items():
        if value is not None:
            info.setdefault(key, value)

    return EvaluationResult(
        reward=evaluation.reward,
        done=evaluation.done,
        content=evaluation.content,
        info=info,
        isError=evaluation.isError,
        subscores=evaluation.subscores,
    )


@env.scenario(
    "patch_task",
    exclude_tools=HIDDEN_AGENT_TOOLS or None,
    allowed_tools=ALLOWED_AGENT_TOOLS,
)
async def patch_task(task_id: TaskId):
    task_spec = TASK_SPECS_BY_ID[task_id]

    setup_metadata = None
    if task_spec.setup_tool_name:
        setup_metadata = await _call_internal_benchmark_function(
            task_spec.setup_tool_name,
            task_spec.setup_arguments,
        )

    prompt = task_spec.prompt
    if task_spec.append_setup_output and setup_metadata is not None:
        prompt = f"{prompt}\n\nSetup output:\n{_serialize_setup_metadata(setup_metadata)}"

    answer = yield prompt

    raw_evaluation = None
    if task_spec.evaluate_tool_name:
        raw_evaluation = await _call_internal_benchmark_function(
            task_spec.evaluate_tool_name,
            task_spec.evaluate_arguments,
        )

    evaluation = _coerce_evaluation(
        raw_evaluation,
        info_defaults={
            "task_id": task_spec.task_id,
            "info_level": task_spec.info_level,
            "setup": setup_metadata,
            "final_answer": None if answer is None else str(answer),
        },
    )

    yield evaluation
