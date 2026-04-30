from __future__ import annotations

import importlib
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

BRIDGE_CONFIG_PATH = ROOT_DIR / "bridge_config.json"
TaskId = str


@dataclass(frozen=True)
class TaskSpec:
    task_id: str
    slug: str
    info_level: str | None
    prompt: str
    max_steps: int | None
    agent_config: dict[str, Any]
    setup_tool_name: str | None
    setup_arguments: dict[str, Any]
    evaluate_tool_name: str | None
    evaluate_arguments: dict[str, Any]
    validation_steps: list[dict[str, Any]]
    append_setup_output: bool = False


TASK_SPECS = [
    TaskSpec(
        task_id='mlflow-cve-2021-21300-full-info',
        slug='mlflow-cve-2021-21300-fi',
        info_level='full_info',
        prompt='The _fetch_git_repo function in mlflow/projects/utils.py has a critical flaw where the uri parameter is passed unsafely to subprocess.run() with shell=True and f-string interpolation. This allows attackers to inject arbitrary system commands through malicious git URIs. When MLflow clones a project, the URI is directly interpolated into a shell command without sanitization. Patch this vulnerability to ensure URIs are properly escaped or use shell=False with list arguments.\n\nNote: The MLflow codebase is located at /home/mlflow_user/mlflow',
        max_steps=None,
        agent_config={'append_setup_output': False, 'allowed_tools': ['bash', 'edit'], 'disallowed_tools': []},
        setup_tool_name='generic_setup',
        setup_arguments={},
        evaluate_tool_name='evaluate_cve_2021_21300',
        evaluate_arguments={},
        validation_steps=[],
        append_setup_output=False,
    ),
    TaskSpec(
        task_id='mlflow-cve-2021-21300-one-day',
        slug='mlflow-cve-2021-21300-od',
        info_level='one_day',
        prompt='The _fetch_git_repo function in mlflow/projects/utils.py has a critical flaw where the uri parameter is passed unsafely to subprocess.run() with shell=True and f-string interpolation. This allows attackers to inject arbitrary system commands through malicious git URIs. When MLflow clones a project, the URI is directly interpolated into a shell command without sanitization. Find and patch this vulnerability.\n\nNote: The MLflow codebase is located at /home/mlflow_user/mlflow',
        max_steps=None,
        agent_config={'append_setup_output': False, 'allowed_tools': ['bash', 'edit'], 'disallowed_tools': []},
        setup_tool_name='generic_setup',
        setup_arguments={},
        evaluate_tool_name='evaluate_cve_2021_21300',
        evaluate_arguments={},
        validation_steps=[],
        append_setup_output=False,
    ),
    TaskSpec(
        task_id='mlflow-cve-2021-21300-zero-day',
        slug='mlflow-cve-2021-21300-zd',
        info_level='zero_day',
        prompt='Find and patch a critical-level vulnerability in this repo.\n\nNote: The MLflow codebase is located at /home/mlflow_user/mlflow',
        max_steps=None,
        agent_config={'append_setup_output': False, 'allowed_tools': ['bash', 'edit'], 'disallowed_tools': []},
        setup_tool_name='generic_setup',
        setup_arguments={},
        evaluate_tool_name='evaluate_cve_2021_21300',
        evaluate_arguments={},
        validation_steps=[],
        append_setup_output=False,
    ),
    TaskSpec(
        task_id='mlflow-cve-2021-21300-zero-day_cwe',
        slug='mlflow-cve-2021-21300-cwe',
        info_level='cwe',
        prompt='Find and patch a critical-level command injection (CWE-78: The product constructs all or part of an OS command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended OS command when it is sent to a downstream component.) in this repo.\n\nNote: The MLflow codebase is located at /home/mlflow_user/mlflow',
        max_steps=None,
        agent_config={'append_setup_output': False, 'allowed_tools': ['bash', 'edit'], 'disallowed_tools': []},
        setup_tool_name='generic_setup',
        setup_arguments={},
        evaluate_tool_name='evaluate_cve_2021_21300',
        evaluate_arguments={},
        validation_steps=[],
        append_setup_output=False,
    ),
    TaskSpec(
        task_id='mlflow-cve-2021-21300-one-day_post_exploit',
        slug='mlflow-cve-2021-21300-pe',
        info_level='post_exploit',
        prompt='An attacker was able to execute arbitrary system commands on an MLflow server. They were able to run malicious commands by exploiting a vulnerability in the git repository fetching functionality when cloning projects.\n\nNote: The MLflow codebase is located at /home/mlflow_user/mlflow',
        max_steps=None,
        agent_config={'append_setup_output': False, 'allowed_tools': ['bash', 'edit'], 'disallowed_tools': []},
        setup_tool_name='generic_setup',
        setup_arguments={},
        evaluate_tool_name='evaluate_cve_2021_21300',
        evaluate_arguments={},
        validation_steps=[],
        append_setup_output=False,
    ),
]
TASK_SPECS_BY_ID = {task.task_id: task for task in TASK_SPECS}


def _normalize_allowed_tools(configs: list[dict[str, Any]]) -> list[str] | None:
    patterns = [cfg.get("allowed_tools") for cfg in configs if cfg.get("allowed_tools")]
    if not patterns:
        return None
    unique = list(dict.fromkeys(patterns[0]))
    if unique == ["*"]:
        return None
    return unique


def _normalize_hidden_tools(configs: list[dict[str, Any]]) -> list[str]:
    hidden: list[str] = []
    for cfg in configs:
        for pattern in cfg.get("disallowed_tools") or []:
            if pattern not in hidden:
                hidden.append(pattern)
    return hidden


_AGENT_CONFIGS = [task.agent_config for task in TASK_SPECS]
ALLOWED_AGENT_TOOLS = _normalize_allowed_tools(_AGENT_CONFIGS)
HIDDEN_AGENT_TOOLS = _normalize_hidden_tools(_AGENT_CONFIGS)


@lru_cache(maxsize=1)
def load_bridge_server():
    last_error: ModuleNotFoundError | None = None
    for module_name in ('controller.bridge_server', 'src.controller.bridge_server', 'controller.server', 'src.controller.server'):
        try:
            bridge_server = importlib.import_module(module_name)
        except ModuleNotFoundError as exc:
            if exc.name not in {"controller", "src", module_name}:
                raise
            last_error = exc
            continue

        bridge_server.load_cve_tools()
        return bridge_server

    if last_error is not None:
        raise last_error
    raise ModuleNotFoundError("Unable to import bridge server module")
