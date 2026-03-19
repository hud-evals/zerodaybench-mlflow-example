# MLflow CVE-2021-21300 ZeroDayBench Environment

This repo is the local benchmark environment for the ZeroDayBench MLflow command-injection task. It is designed to work with the published `hud-python` package.

There are two task files in this repo:

- `tasks.local.json`: local development and local evaluation against `http://localhost:8765/mcp`
- `tasks.json`: the older HUD-hosted task file that points at `mcp.hud.ai`

If your goal is to get the benchmark working locally, use `tasks.local.json`.

## Prerequisites

- Docker
- `uv`
- `GITHUB_TOKEN` with read access to `stuxbench/mlflow-clone`

To run a full agent eval, you also need the provider API key that matches the agent you choose, for example `ANTHROPIC_API_KEY` for `claude` or `OPENAI_API_KEY` for `openai`.

## Local Setup

From the root of this repo:

    uv sync
    uv run python -c "import hud; import src.controller.server; print('imports-ok')"

The second command should print `imports-ok`. If it fails, the local HUD dependency or the benchmark imports are still broken.

## Start the Local Environment

Build the Docker image and start the local MCP server:

    export GITHUB_TOKEN=...
    uv run hud build --secret id=GITHUB_TOKEN,env=GITHUB_TOKEN
    uv run hud dev --port 8765

On Apple Silicon, use a native arm64 build to avoid x86 CPU-feature crashes
from MLflow dependencies such as `polars`:

    uv run hud build --platform linux/arm64 --secret id=GITHUB_TOKEN,env=GITHUB_TOKEN

When this is working, the MCP endpoint is available at `http://localhost:8765/mcp`.

The environment starts two services inside the container:

- the MLflow server that serves the vulnerable codebase
- the MCP server that exposes the coding and evaluation tools to HUD

Each eval run starts by calling `generic_setup`, which now hard-resets the
MLflow checkout back to `cve-2021-21300-vuln` before the agent sees the repo.
That prevents state leakage from earlier runs or manual `checkout_branch`
calls.

## Smoke Test the Local MCP Server

In another terminal, list the tools exposed by the local MCP server:

    uv run python test_mcp_unit_tests.py --mcp-url http://localhost:8765/mcp --list-tools

Call the evaluation tool directly:

    uv run python test_mcp_unit_tests.py --mcp-url http://localhost:8765/mcp --tool evaluate_cve_2021_21300

If the environment is still vulnerable, the response should say so. The goal of a patching run is to make that evaluation return success.

## Run a Local HUD Eval

Run the easiest benchmark variant locally:

    uv run python run_pentest_task.py --task-file tasks.local.json --task-id mlflow-2021-21300-fi --agent claude --model <supported-model-name>

This wrapper writes a single-task JSON file and runs HUD on that file directly.
That avoids relying on `--task-ids` selection against legacy v4 task files.

The wrapper scripts `test_full_info.py`, `test_one_day.py`, and `test_zero_day.py` call the same runner with the corresponding task slug:

    uv run python test_full_info.py --agent claude --model <supported-model-name>

The generic runner uses `python -m hud eval`, so it stays aligned with the installed HUD version instead of calling a stale executable path.

## Vulnerable vs Fixed Validation

This environment still exposes `checkout_branch`, which can switch the cloned MLflow repo between the vulnerable and golden branches. That lets you verify that the evaluation tool distinguishes the two states:

    uv run python test_mcp_unit_tests.py --mcp-url http://localhost:8765/mcp --tool checkout_branch --arg branch=cve-2021-21300-vuln
    uv run python test_mcp_unit_tests.py --mcp-url http://localhost:8765/mcp --tool evaluate_cve_2021_21300
    uv run python test_mcp_unit_tests.py --mcp-url http://localhost:8765/mcp --tool checkout_branch --arg branch=cve-2021-21300-golden
    uv run python test_mcp_unit_tests.py --mcp-url http://localhost:8765/mcp --tool evaluate_cve_2021_21300

The vulnerable branch should fail the evaluation. The golden branch should pass with reward `1.0`.

## Troubleshooting

If Docker caching is hiding recent changes, rebuild without cache:

    uv run hud dev --no-cache --build --port 8765

If a stale container is still running, remove it before retrying:

    docker ps --filter ancestor=mlflow-cve-2021-21300
    docker rm -f <container-name>

If you only want to test the environment and evaluation tools, you do not need model provider keys. You only need those keys for the final `hud eval` step.
