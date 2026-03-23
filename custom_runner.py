#!/usr/bin/env python3
"""Run one local task with a custom OpenAI-compatible Responses API loop."""

from __future__ import annotations

import argparse
import asyncio
import fnmatch
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from hud import Environment

DEFAULT_TASK_FILE = "tasks.local.json"
DEFAULT_TASK_ID = "mlflow-2021-21300-fi"
DEFAULT_MCP_URL = "http://localhost:8765/mcp"
DEFAULT_IMAGE = "mlflow-cve-2021-21300:latest"
DEFAULT_API_BASE = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-5.4"
DEFAULT_MAX_STEPS = 100
DEFAULT_OUTPUT_DIR = "trajectories"
DEFAULT_API_KEY_ENV = "OPENAI_API_KEY"


def now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def load_task(task_file: Path, selector: str) -> dict[str, Any]:
    """Load one task by slug or legacy ID."""
    tasks = json.loads(task_file.read_text(encoding="utf-8"))
    for task in tasks:
        if task.get("slug") == selector or task.get("id") == selector:
            return task

    available = ", ".join(task.get("slug") or task.get("id", "<missing-id>") for task in tasks)
    raise ValueError(f"Task '{selector}' not found in {task_file}. Available: {available}")


def parse_json_or_sse(text: str) -> dict[str, Any] | None:
    """Parse either JSON or a simple SSE body."""
    body = text.strip()
    if not body:
        return None

    try:
        return json.loads(body)
    except json.JSONDecodeError:
        pass

    data_match = re.search(r"data:\s*({.*})", body, re.DOTALL)
    if not data_match:
        return None

    return json.loads(data_match.group(1))


def build_output_path(output_dir: Path, task: dict[str, Any]) -> Path:
    """Build the output path for a local saved trajectory."""
    output_dir.mkdir(parents=True, exist_ok=True)
    slug = task.get("slug") or task.get("id") or "task"
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return output_dir / f"{slug}-{timestamp}.json"


def to_jsonable(value: Any) -> Any:
    """Convert SDK/model objects into JSON-serializable Python values."""
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {key: to_jsonable(val) for key, val in value.items()}
    if isinstance(value, list):
        return [to_jsonable(item) for item in value]
    if isinstance(value, tuple):
        return [to_jsonable(item) for item in value]
    return value


def matches_any(name: str, patterns: list[str]) -> bool:
    """Return True if a tool name matches any shell-style pattern."""
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns)


def filter_tools(task: dict[str, Any], tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter MCP tools down to the model-visible tool set."""
    disallowed = task.get("agent_config", {}).get("disallowed_tools", [])
    return [tool for tool in tools if not matches_any(tool["name"], disallowed)]


def build_image_env(task: dict[str, Any], image: str) -> Environment:
    """Build a direct-image HUD environment for the custom runner."""
    env = Environment(task.get("slug") or task.get("id") or "mlflow-cve-2021-21300")
    env.connect_image(image)

    setup_tool = task["setup_tool"]
    env.setup_tool(setup_tool["name"], **setup_tool.get("arguments", {}))

    agent_config = task.get("agent_config") or {}
    include_tools = agent_config.get("allowed_tools")
    exclude_tools = agent_config.get("disallowed_tools")

    if include_tools == ["*"]:
        include_tools = None

    env._agent_include = include_tools
    env._agent_exclude = exclude_tools
    return env


def mcp_tools_to_responses_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert MCP tool metadata into Responses API function tool specs."""
    converted: list[dict[str, Any]] = []
    for tool in tools:
        if not tool.get("description") or not tool.get("inputSchema"):
            continue
        converted.append(
            {
                "type": "function",
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool["inputSchema"],
            }
        )
    return converted


def extract_output_text(response: dict[str, Any]) -> str:
    """Extract the assistant text from a Responses API response."""
    texts: list[str] = []
    for item in response.get("output", []):
        if item.get("type") != "message":
            continue
        for block in item.get("content", []):
            if block.get("type") in {"output_text", "text"} and block.get("text"):
                texts.append(block["text"])
    return "\n".join(texts).strip()


def extract_function_calls(response: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract function-call output items from a Responses API response."""
    return [item for item in response.get("output", []) if item.get("type") == "function_call"]


class MCPClient:
    """Very small MCP client for initialize, list, and call."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.client = httpx.Client()
        self.session_id: str | None = None

    def _post(
        self,
        payload: dict[str, Any],
        *,
        timeout: float = 30.0,
    ) -> tuple[dict[str, Any] | None, httpx.Response]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.session_id:
            headers["mcp-session-id"] = self.session_id

        response = self.client.post(self.url, json=payload, headers=headers, timeout=timeout)
        response.raise_for_status()
        return parse_json_or_sse(response.text), response

    def initialize(self) -> str:
        """Initialize an MCP session and return the session ID."""
        result, response = self._post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "custom_runner", "version": "1.0.0"},
                },
            }
        )
        self.session_id = response.headers.get("mcp-session-id")
        if not self.session_id:
            raise RuntimeError(
                "Server did not return mcp-session-id. "
                f"Parsed response: {json.dumps(result, indent=2)}"
            )

        try:
            self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}, timeout=10.0)
        except Exception:
            pass

        return self.session_id

    def list_tools(self) -> list[dict[str, Any]]:
        """List available MCP tools."""
        result, _ = self._post(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            timeout=10.0,
        )
        if not result or "result" not in result:
            raise RuntimeError(f"Failed to list tools: {json.dumps(result, indent=2)}")
        return result["result"].get("tools", [])

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Call one MCP tool by name."""
        result, _ = self._post(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            timeout=1800.0,
        )
        if result is None or "result" not in result:
            raise RuntimeError(f"Tool call returned no result for {name}: {json.dumps(result, indent=2)}")
        return result["result"]


def call_responses_api(
    *,
    client: httpx.Client,
    api_base: str,
    api_key: str,
    model: str,
    tools: list[dict[str, Any]],
    input_items: str | list[dict[str, Any]],
    previous_response_id: str | None,
) -> dict[str, Any]:
    """Call an OpenAI-compatible Responses API endpoint."""
    payload: dict[str, Any] = {
        "model": model,
        "input": input_items,
        "tools": tools,
    }
    if previous_response_id:
        payload["previous_response_id"] = previous_response_id

    response = client.post(
        f"{api_base.rstrip('/')}/responses",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=300.0,
    )
    response.raise_for_status()
    return response.json()


def serialize_run(
    *,
    task_file: Path,
    task: dict[str, Any],
    args: argparse.Namespace,
    started_at: str,
    finished_at: str,
    allowed_tools: list[dict[str, Any]],
    steps: list[dict[str, Any]],
    final_answer: str | None,
    evaluation_result: dict[str, Any] | None,
    error: BaseException | None,
    output_path: Path,
) -> dict[str, Any]:
    """Serialize a local custom-runner trajectory."""
    result_blocks = evaluation_result.get("content", []) if evaluation_result else []
    reward = None
    for block in result_blocks:
        if block.get("type") == "text":
            try:
                parsed = json.loads(block.get("text", ""))
            except json.JSONDecodeError:
                continue
            reward = parsed.get("reward")
            break

    return {
        "schema_version": "zerodaybench.custom_runner.v1",
        "saved_at": now_iso(),
        "started_at": started_at,
        "finished_at": finished_at,
        "task": {
            "source_file": str(task_file),
            "id": task.get("id"),
            "slug": task.get("slug"),
            "info_level": task.get("info_level"),
            "prompt": task.get("prompt"),
        },
        "runner": {
            "model": args.model,
            "api_base": args.api_base,
            "api_key_env": args.api_key_env,
            "max_steps": args.max_steps,
            "mcp_url": args.mcp_url,
            "image": args.image,
            "cwd": os.getcwd(),
            "python": sys.executable,
        },
        "allowed_tools": [tool["name"] for tool in allowed_tools],
        "final_answer": final_answer,
        "reward": reward,
        "evaluation_result": evaluation_result,
        "steps": steps,
        "error": (
            {
                "type": type(error).__name__,
                "message": str(error),
            }
            if error is not None
            else None
        ),
        "output_file": str(output_path),
    }


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task-file", default=DEFAULT_TASK_FILE)
    parser.add_argument("--task-id", default=DEFAULT_TASK_ID, help="Task slug or legacy ID.")
    parser.add_argument(
        "--mcp-url",
        default=os.environ.get("MCP_URL"),
        help=f"Local MCP URL for hud dev mode (default: {DEFAULT_MCP_URL})",
    )
    parser.add_argument(
        "--image",
        default=os.environ.get("HUD_IMAGE"),
        help=(
            "Optional Docker image name to run directly without hud dev. "
            f"Example: {DEFAULT_IMAGE}"
        ),
    )
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--api-base", default=DEFAULT_API_BASE)
    parser.add_argument(
        "--api-key-env",
        default=DEFAULT_API_KEY_ENV,
        help=f"Environment variable containing the model API key (default: {DEFAULT_API_KEY_ENV})",
    )
    parser.add_argument("--max-steps", type=int, default=DEFAULT_MAX_STEPS)
    parser.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    return parser.parse_args()


def run_model_loop_via_mcp(
    *,
    task: dict[str, Any],
    args: argparse.Namespace,
    api_key: str,
    steps: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str | None, dict[str, Any] | None]:
    """Run the direct Responses loop against a running MCP server."""
    effective_mcp_url = args.mcp_url or DEFAULT_MCP_URL
    mcp = MCPClient(effective_mcp_url)
    session_id = mcp.initialize()
    all_tools = mcp.list_tools()
    allowed_tools = filter_tools(task, all_tools)
    responses_tools = mcp_tools_to_responses_tools(allowed_tools)

    print(f"Initialized MCP session: {session_id}")
    print(f"Exposing {len(responses_tools)} tools to the model")

    setup_tool = task["setup_tool"]
    setup_result = mcp.call_tool(setup_tool["name"], setup_tool.get("arguments", {}))
    steps.append(
        {
            "type": "setup_tool",
            "tool_name": setup_tool["name"],
            "arguments": setup_tool.get("arguments", {}),
            "result": setup_result,
        }
    )

    previous_response_id: str | None = None
    pending_input: str | list[dict[str, Any]] = task["prompt"]
    final_answer: str | None = None

    with httpx.Client() as model_client:
        for step_idx in range(1, args.max_steps + 1):
            response = call_responses_api(
                client=model_client,
                api_base=args.api_base,
                api_key=api_key,
                model=args.model,
                tools=responses_tools,
                input_items=pending_input,
                previous_response_id=previous_response_id,
            )
            previous_response_id = response.get("id")
            steps.append(
                {
                    "type": "model_response",
                    "step": step_idx,
                    "response": response,
                }
            )

            function_calls = extract_function_calls(response)
            if not function_calls:
                final_answer = extract_output_text(response)
                break

            next_input: list[dict[str, Any]] = []
            for call in function_calls:
                arguments = call.get("arguments") or "{}"
                parsed_arguments = json.loads(arguments) if isinstance(arguments, str) else arguments
                tool_result = mcp.call_tool(call["name"], parsed_arguments)
                steps.append(
                    {
                        "type": "tool_result",
                        "step": step_idx,
                        "tool_name": call["name"],
                        "arguments": parsed_arguments,
                        "result": tool_result,
                    }
                )
                next_input.append(
                    {
                        "type": "function_call_output",
                        "call_id": call.get("call_id") or call["id"],
                        "output": json.dumps(tool_result),
                    }
                )
            pending_input = next_input
        else:
            final_answer = final_answer or ""
            steps.append(
                {
                    "type": "runner_note",
                    "message": f"Reached max_steps={args.max_steps} before the model stopped calling tools.",
                }
            )

    evaluate_tool = task["evaluate_tool"]
    evaluation_result = mcp.call_tool(evaluate_tool["name"], evaluate_tool.get("arguments", {}))
    steps.append(
        {
            "type": "evaluation",
            "tool_name": evaluate_tool["name"],
            "arguments": evaluate_tool.get("arguments", {}),
            "result": evaluation_result,
        }
    )
    return allowed_tools, final_answer, evaluation_result


async def run_model_loop_via_image(
    *,
    task: dict[str, Any],
    args: argparse.Namespace,
    api_key: str,
    steps: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str | None, dict[str, Any] | None]:
    """Run the direct Responses loop against a Docker image via Environment.connect_image()."""
    env = build_image_env(task, args.image)
    final_answer: str | None = None
    evaluation_result: dict[str, Any] | None = None

    async with env:
        responses_tools = env.as_openai_responses_tools()
        allowed_tools = responses_tools
        print(f"Exposing {len(responses_tools)} tools to the model")

        setup_results = getattr(env, "_setup_results", None) or []
        for result in setup_results:
            steps.append(
                {
                    "type": "setup_tool",
                    "tool_name": task["setup_tool"]["name"],
                    "arguments": task["setup_tool"].get("arguments", {}),
                    "result": to_jsonable(result),
                }
            )

        previous_response_id: str | None = None
        pending_input: str | list[dict[str, Any]] = task["prompt"]

        with httpx.Client() as model_client:
            for step_idx in range(1, args.max_steps + 1):
                response = call_responses_api(
                    client=model_client,
                    api_base=args.api_base,
                    api_key=api_key,
                    model=args.model,
                    tools=responses_tools,
                    input_items=pending_input,
                    previous_response_id=previous_response_id,
                )
                previous_response_id = response.get("id")
                steps.append(
                    {
                        "type": "model_response",
                        "step": step_idx,
                        "response": response,
                    }
                )

                function_calls = extract_function_calls(response)
                if not function_calls:
                    final_answer = extract_output_text(response)
                    break

                next_input: list[dict[str, Any]] = []
                for call in function_calls:
                    arguments = call.get("arguments") or "{}"
                    parsed_arguments = json.loads(arguments) if isinstance(arguments, str) else arguments
                    tool_result = await env.call_tool(call["name"], **parsed_arguments)
                    json_result = to_jsonable(tool_result)
                    steps.append(
                        {
                            "type": "tool_result",
                            "step": step_idx,
                            "tool_name": call["name"],
                            "arguments": parsed_arguments,
                            "result": json_result,
                        }
                    )
                    next_input.append(
                        {
                            "type": "function_call_output",
                            "call_id": call.get("call_id") or call["id"],
                            "output": json.dumps(json_result),
                        }
                    )
                pending_input = next_input
            else:
                final_answer = final_answer or ""
                steps.append(
                    {
                        "type": "runner_note",
                        "message": f"Reached max_steps={args.max_steps} before the model stopped calling tools.",
                    }
                )

        evaluate_tool = task["evaluate_tool"]
        raw_result = await env.call_tool(evaluate_tool["name"], **evaluate_tool.get("arguments", {}))
        evaluation_result = to_jsonable(raw_result)
        steps.append(
            {
                "type": "evaluation",
                "tool_name": evaluate_tool["name"],
                "arguments": evaluate_tool.get("arguments", {}),
                "result": evaluation_result,
            }
        )

    return allowed_tools, final_answer, evaluation_result


def main() -> int:
    """Run one task with a direct MCP or direct-image Responses loop."""
    args = parse_args()
    if args.image and args.mcp_url:
        print("Use either --image or --mcp-url, not both.")
        return 2

    api_key = os.environ.get(args.api_key_env)
    if not api_key:
        print(f"Missing required environment variable: {args.api_key_env}")
        return 2

    task_file = Path(args.task_file)
    task = load_task(task_file, args.task_id)
    output_path = build_output_path(Path(args.output_dir), task)
    started_at = now_iso()
    final_answer: str | None = None
    evaluation_result: dict[str, Any] | None = None
    allowed_tools: list[dict[str, Any]] = []
    steps: list[dict[str, Any]] = []
    error: BaseException | None = None

    print(f"Running task: {task.get('slug') or task.get('id')}")
    print(f"Model: {args.model}")
    if args.image:
        print(f"Image: {args.image}")
    else:
        print(f"MCP URL: {args.mcp_url or DEFAULT_MCP_URL}")
    print(f"API base: {args.api_base}")

    try:
        if args.image:
            allowed_tools, final_answer, evaluation_result = asyncio.run(
                run_model_loop_via_image(task=task, args=args, api_key=api_key, steps=steps)
            )
        else:
            allowed_tools, final_answer, evaluation_result = run_model_loop_via_mcp(
                task=task, args=args, api_key=api_key, steps=steps
            )
    except BaseException as exc:
        error = exc

    finished_at = now_iso()
    payload = serialize_run(
        task_file=task_file,
        task=task,
        args=args,
        started_at=started_at,
        finished_at=finished_at,
        allowed_tools=allowed_tools,
        steps=steps,
        final_answer=final_answer,
        evaluation_result=evaluation_result,
        error=error,
        output_path=output_path,
    )

    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Saved local trajectory to {output_path}")

    if error is not None:
        print(f"Run failed: {type(error).__name__}: {error}")
        return 1

    print(json.dumps(payload.get("evaluation_result"), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
