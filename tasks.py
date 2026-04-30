from __future__ import annotations

from hud.types import MCPToolCall

from env import patch_task
from task_catalog import TASK_SPECS

tasks = []

for spec in TASK_SPECS:
    task = patch_task.task(task_id=spec.task_id)
    task.slug = spec.slug
    task.agent_config = dict(spec.agent_config)
    task.metadata["legacy_task_id"] = spec.task_id
    task.metadata["legacy_agent_config"] = spec.agent_config
    if spec.info_level is not None:
        task.metadata["info_level"] = spec.info_level
    if spec.max_steps is not None:
        task.metadata["max_steps"] = spec.max_steps
    if spec.validation_steps:
        task.validation = [MCPToolCall(**step) for step in spec.validation_steps]
    tasks.append(task)
